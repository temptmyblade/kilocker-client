#!/usr/bin/env bash
# Build the kilocker_client wheel and the kilocker-sidecar image from one commit, reproducibly, and print
# the wheel sha256 and the image digest. The same commit gives the same two values on any machine
# (RELEASE.md: how a release is recorded and checked).
#
#   packaging/sidecar/build.sh --out <dir> [--commit <rev>] [--wheel-only]
#
#   --commit      what to build (default HEAD). Always the committed tree (git archive), never the working tree.
#   --wheel-only  only the wheel (any platform: it is pure Python). Without it the linux/amd64 image is
#                 built too, which needs an amd64 machine (or emulation).
#
# Needs git, python3, docker with the buildx plugin, and access to Docker Hub and PyPI. Every run uses a
# fresh BuildKit builder (the pinned image below) and removes it afterwards, so nothing is cached between runs.
# DOCKER overrides the docker command, e.g. DOCKER="sudo -n docker" when only root reaches the daemon
# (git and the output files stay with the calling user).
# Writes to <out>: kilocker_client-<v>-py3-none-any.whl, kilocker-sidecar-<v>.oci.tar (the image, OCI
# layout) and build.json (the record); loads the image into docker as kilocker-sidecar:<v>. Pushes nothing.
set -euo pipefail
DOCKER=${DOCKER:-docker}
# The BuildKit release that builds the image; its output (layer tars, gzip) is part of the digest.
BUILDKIT=moby/buildkit:v0.34.2@sha256:c5f8862f52499773af85bc07695b2379ef08e8002352b0df2c4864c91d78dabe
PLATFORM=linux/amd64

OUT="" REV=HEAD WHEEL_ONLY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT=$2; shift 2 ;;
    --commit) REV=$2; shift 2 ;;
    --wheel-only) WHEEL_ONLY=1; shift ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
[ -n "$OUT" ] || { echo "usage: build.sh --out <dir> [--commit <rev>] [--wheel-only]" >&2; exit 2; }
ROOT=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
COMMIT=$(git -C "$ROOT" rev-parse --verify "$REV^{commit}")
# The time of the last commit that changed what goes into the build, so unrelated commits keep the same hashes.
SDE=$(git -C "$ROOT" log -1 --format=%ct "$COMMIT" -- kilocker_client packaging/sidecar)
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

CTX=$(mktemp -d "${TMPDIR:-/tmp}/kilocker-sidecar-ctx.XXXXXX")
BUILDER=kilocker-sidecar-$$
cleanup() { $DOCKER buildx rm --force "$BUILDER" >/dev/null 2>&1 || true; rm -rf -- "$CTX"; }
trap cleanup EXIT
git -C "$ROOT" archive --format=tar "$COMMIT" kilocker_client packaging/sidecar | tar -x -p -C "$CTX"

# The build backend pinned in pyproject.toml is the one hash-locked in build-requirements.txt.
PIN=$(sed -n 's/^requires = \["setuptools==\([^"]*\)"\]$/\1/p' "$CTX/kilocker_client/pyproject.toml")
LOCK=$(sed -n 's/^setuptools==\([^ ]*\) .*/\1/p' "$CTX/packaging/sidecar/build-requirements.txt")
[ -n "$PIN" ] && [ "$PIN" = "$LOCK" ] || { echo "build.sh: pyproject pins setuptools '$PIN', build-requirements.txt '$LOCK'" >&2; exit 1; }
VERSION=$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' "$CTX/kilocker_client/__init__.py")
[ -n "$VERSION" ] || { echo "build.sh: no __version__ in kilocker_client/__init__.py" >&2; exit 1; }
WHEEL=kilocker_client-$VERSION-py3-none-any.whl
TAG=kilocker-sidecar:$VERSION
IMAGE_TAR=kilocker-sidecar-$VERSION.oci.tar

$DOCKER buildx create --name "$BUILDER" --driver docker-container --driver-opt "image=$BUILDKIT" --bootstrap >/dev/null
build() {
  $DOCKER buildx build --builder "$BUILDER" --no-cache --pull --provenance=false --sbom=false \
    --build-arg "SOURCE_DATE_EPOCH=$SDE" -f "$CTX/packaging/sidecar/Dockerfile" "$@" "$CTX"
}

# Outputs come back on stdout (dest=-) so the files belong to the calling user.
rm -f -- "$OUT/$WHEEL" "$OUT/$IMAGE_TAR" "$OUT/build.json"
mkdir "$CTX/dist"
build --progress=plain --target dist --output "type=tar,dest=-" 2> "$OUT/build-wheel.log" | tar -x -C "$CTX/dist" \
  || { tail -40 "$OUT/build-wheel.log" >&2; exit 1; }
[ -f "$CTX/dist/$WHEEL" ] || { echo "build.sh: $WHEEL not built" >&2; ls "$CTX/dist" >&2; exit 1; }
cp "$CTX/dist/$WHEEL" "$OUT/$WHEEL"

if [ -z "$WHEEL_ONLY" ]; then
  build --progress=plain --platform "$PLATFORM" \
    --output "type=oci,dest=-,name=docker.io/library/$TAG,rewrite-timestamp=true" > "$OUT/$IMAGE_TAR" 2> "$OUT/build-image.log" \
    || { tail -40 "$OUT/build-image.log" >&2; exit 1; }
fi

BASE=$(sed -n 's/^ARG BASE=//p' "$CTX/packaging/sidecar/Dockerfile")
IMAGE_ARG=$IMAGE_TAR; [ -z "$WHEEL_ONLY" ] || IMAGE_ARG=-
python3 - "$OUT" "$WHEEL" "$IMAGE_ARG" "$COMMIT" "$SDE" "$BASE" "$BUILDKIT" "$PLATFORM" <<'PY'
import hashlib, json, sys, tarfile
out, wheel, image_tar, commit, sde, base, buildkit, platform = sys.argv[1:]
rec = {"commit": commit, "source_date_epoch": int(sde), "base_image": base, "buildkit": buildkit,
       "wheel": wheel, "wheel_sha256": hashlib.sha256(open(f"{out}/{wheel}", "rb").read()).hexdigest()}
if image_tar != "-":                                  # "-": --wheel-only
    with tarfile.open(f"{out}/{image_tar}") as t:
        blob = lambda d: json.load(t.extractfile("blobs/" + d.replace(":", "/")))
        index = json.load(t.extractfile("index.json"))
        [m] = index["manifests"]                      # one platform, no attestations
        manifest = blob(m["digest"])
        if "manifests" in manifest:                   # an index around the one platform manifest
            [m] = manifest["manifests"]
            manifest = blob(m["digest"])
        config = blob(manifest["config"]["digest"])
    rec.update(platform=platform, image=image_tar, image_digest=m["digest"], image_config=manifest["config"]["digest"],
               image_created=config.get("created"), image_layers=len(manifest["layers"]),
               image_bytes=sum(l["size"] for l in manifest["layers"]))
with open(f"{out}/build.json", "w") as f:
    json.dump(rec, f, indent=1, sort_keys=True)
    f.write("\n")
print(f"commit        {commit}  (SOURCE_DATE_EPOCH {sde})")
print(f"buildkit      {buildkit}")
print(f"base          {base}")
print(f"wheel         {wheel}  sha256 {rec['wheel_sha256']}")
if "image_digest" in rec:
    print(f"image digest  {rec['image_digest']}  ({platform}, {rec['image_layers']} layers, created {rec['image_created']})")
    print(f"image config  {rec['image_config']}")
PY
if [ -z "$WHEEL_ONLY" ]; then
  $DOCKER load -i "$OUT/$IMAGE_TAR" >/dev/null
  echo "loaded        $TAG"
fi
