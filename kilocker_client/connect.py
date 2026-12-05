"""Platform sign-in: a platform signs one of its own users in to KiLocker with its app key.

A platform that sends a user to KiLocker's connect page may add a signed statement of who that user is on the
platform. KiLocker then signs the visitor in to the account of (this app, this user), made on first use, and that
session can only run the connect flow for this app. The platform's server makes the five link parameters:

    from kilocker_client import connect
    q = connect.user_params(app_key, client_id, user="10042", user_name="k***@example.com",
                            redirect_uri=redirect_uri, state=state)
    link = "https://app.kilocker.com/connect?" + urllib.parse.urlencode(
        {"client_id": client_id, "connector": "openai", "redirect_uri": redirect_uri, "state": state, **q})

`app_key` is the app's Ed25519 private key, the one registered in the KiLocker console (kilocker-sidecar
--new-app-key writes it): an Ed25519PrivateKey or the path of its PEM file. It never leaves the platform's
server; make the link there, not in the browser.

What the app key signs (Ed25519, the exact bytes):

    kilocker-user/1|<client_id>|<user>|<hex sha256(redirect_uri)>|<hex sha256(state)>|<user_at>|<user_nonce>|<hex sha256(user_name)>

    user        the platform's own id of the user: [A-Za-z0-9_-]{1,64}. It names the KiLocker account, so it must
                never change for a user and never be reused for another one.
    user_name   what KiLocker's pages show as the signed-in user (a masked email, a nickname): 1-64 characters,
                no control characters; display only.
    user_at     Unix time in whole seconds when the link was made. KiLocker accepts a link for a short time only,
                so make it when the user clicks, not ahead of time.
    user_nonce  [A-Za-z0-9_-]{16,64}, fresh for every link; KiLocker accepts each one once.
    redirect_uri, state   exactly the values of the same link (the text before URL encoding); state is required.
                          Check state on the callback, as for any connect link.

redirect_uri, state and user_name enter as lower-case hex SHA-256 of their UTF-8 bytes, so no field can contain
the separator. The link carries user, user_name, user_at, user_nonce and user_sig (the 64-byte signature as
base64url without padding) beside the usual connect parameters.
"""
import base64
import hashlib
import os
import re
import secrets
import time
import unicodedata

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

MAGIC = "kilocker-user/1"
_CLIENT_ID = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
_USER = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
_NONCE = re.compile(r"[A-Za-z0-9_-]{16,64}\Z")
USER_NAME_MAX = 64
USER_AT_MAX = 10 ** 11      # whole seconds; a time in milliseconds is above it


def _sha(text, what):
    try:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()
    except UnicodeEncodeError:
        raise ValueError(f"{what} is not valid text") from None


def _check(client_id, user, redirect_uri, state, user_at, user_nonce, user_name):
    for what, v in (("client_id", client_id), ("user", user), ("redirect_uri", redirect_uri), ("state", state),
                    ("user_nonce", user_nonce), ("user_name", user_name)):
        if not isinstance(v, str):
            raise ValueError(f"{what} must be text")
    if not _CLIENT_ID.match(client_id):
        raise ValueError("client_id is not an app id")
    if not _USER.match(user):
        raise ValueError("user must be 1-64 characters of A-Z a-z 0-9 _ -")
    if not redirect_uri:
        raise ValueError("redirect_uri is required")
    if not state:
        raise ValueError("state is required")
    if isinstance(user_at, bool) or not isinstance(user_at, int) or not 0 < user_at < USER_AT_MAX:
        raise ValueError("user_at must be Unix time in whole seconds (an int)")
    if not _NONCE.match(user_nonce):
        raise ValueError("user_nonce must be 16-64 characters of A-Z a-z 0-9 _ -")
    if not 1 <= len(user_name) <= USER_NAME_MAX:
        raise ValueError(f"user_name must be 1-{USER_NAME_MAX} characters")
    if any(unicodedata.category(c) == "Cc" for c in user_name):
        raise ValueError("user_name must not contain control characters")


def user_message(client_id, user, redirect_uri, state, user_at, user_nonce, user_name):
    """The exact bytes the app key signs for one sign-in link (format in the module docstring). ValueError when
    a value is not allowed."""
    _check(client_id, user, redirect_uri, state, user_at, user_nonce, user_name)
    return (f"{MAGIC}|{client_id}|{user}|{_sha(redirect_uri, 'redirect_uri')}|{_sha(state, 'state')}|{user_at}|"
            f"{user_nonce}|{_sha(user_name, 'user_name')}").encode()


def user_params(app_key, client_id, user, user_name, redirect_uri, state, now=None, nonce=None):
    """The five link parameters that sign `user` of app `client_id` in to KiLocker: {"user", "user_name",
    "user_at", "user_nonce", "user_sig"}, all text, ready for urllib.parse.urlencode beside client_id, connector,
    redirect_uri and state of the same link.

    app_key: the app's Ed25519 private key (Ed25519PrivateKey, or the path of its PEM file). now: Unix seconds
    (default: this machine's clock). nonce: default a fresh random one. ValueError when a value is not allowed."""
    if isinstance(app_key, (str, os.PathLike)):
        from .delegate import load_app_key          # the same key file the sidecar and ticket signing use
        app_key = load_app_key(app_key)
    if not isinstance(app_key, Ed25519PrivateKey):
        raise ValueError("app_key must be the app's Ed25519 private key or the path of its PEM file")
    user_at = int(time.time()) if now is None else now
    user_nonce = secrets.token_urlsafe(16) if nonce is None else nonce
    sig = app_key.sign(user_message(client_id, user, redirect_uri, state, user_at, user_nonce, user_name))
    return {"user": user, "user_name": user_name, "user_at": str(user_at), "user_nonce": user_nonce,
            "user_sig": base64.urlsafe_b64encode(sig).rstrip(b"=").decode()}
