# kilocker-client

The client side of [KiLocker](https://kilocker.com): call AI provider APIs with a key someone granted you,
without that key ever reaching your machine.

It has two parts:

- **SDK** (`kilocker_client`) for Python 3.11+.
- **`kilocker-sidecar`**, a local HTTP proxy. Point any HTTP client (an OpenAI or Anthropic SDK, litellm,
  curl) at it, e.g. `http://127.0.0.1:8787/<grant>/api.openai.com/v1`. Any `Authorization` header your
  client sends is dropped; responses, including streams, pass through byte for byte.

## Install

```
pip install ./kilocker_client
kilocker-sidecar --help
```

Run it as a container, a systemd service or on Kubernetes with the examples in `packaging/sidecar/`.

## Platform mode

On your own server, with the app credentials from the KiLocker console:

```
kilocker-sidecar --new-app-key /secure/app.key      # once: register the printed public key in the console
KILOCKER_CLIENT_ID=cli_... KILOCKER_CLIENT_SECRET=cks_... KILOCKER_APP_KEY_FILE=/secure/app.key \
  kilocker-sidecar --listen 127.0.0.1:8787
```

## Ticket mode

On an end user's machine, with a ticket issued by the platform:

```
kilocker-sidecar --new-session-key ~/.kilocker/session.key   # once: give the printed key to the platform
kilocker-sidecar --ticket ticket.json --session-key ~/.kilocker/session.key
```

`GET /healthz` reports whether the sidecar can reach KiLocker right now.

## Reproducible builds

One commit always builds the same wheel and the same container image, byte for byte:

```
packaging/sidecar/build.sh --out ./build --commit <tag or sha>
```

Compare the printed wheel sha256 and image digest with `RELEASES.md`. `packaging/sidecar/RELEASE.md`
explains the check.

## Licence

Apache License 2.0, see `LICENSE`. Changes are listed in `kilocker_client/CHANGELOG.md`.
