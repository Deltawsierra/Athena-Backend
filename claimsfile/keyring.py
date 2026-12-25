"""The public keys a claims file is checked with.

This service signs no claims file and holds no signer's key. It reads public keys only,
from the setting ``CLAIMS_FILE_KEYRING``: a document in the form the engine publishes its
own keyring in, whose ``roles`` hold each role's ``keys`` by key id, each a base64
``public_key`` and a ``status``. ``claims-signer`` signs a claims file and
``claims-auditor`` an audit of one; any other role is filed under its name, so a file
signed by one of its keys is refused for the role and not as unknown. An ``active`` or a
``retired`` key verifies, a ``revoked`` one verifies nothing.

Without the setting there are no keys, and no file ever reads as current. A signer's old
key stays in the document as ``retired`` for as long as a version it signed is to be read.
"""

from __future__ import annotations

import base64

from django.conf import settings

SETTING = "CLAIMS_FILE_KEYRING"

#: A published key of one of these statuses verifies; a ``revoked`` one verifies nothing.
VERIFYING_STATUSES = ("active", "retired")


class KeyringUnreadable(Exception):
    """The configured document is not one this service can read keys from."""


def _published_keys(document) -> list[bytes]:
    """The verifying keys of one role's ``document``, in the order of their ids, or
    :class:`KeyringUnreadable`, which names the key at fault and never repeats its text.

    The form is the one the economics receipts' keys are read in. The reader is this
    app's own, so that nothing here imports that package."""
    if not isinstance(document, dict) or not isinstance(document.get("keys"), dict):
        raise KeyringUnreadable("a published keyring is an object with a keys object")
    keys = []
    for key_id, entry in sorted(document["keys"].items()):
        status = entry.get("status") if isinstance(entry, dict) else None
        if status not in (*VERIFYING_STATUSES, "revoked"):
            raise KeyringUnreadable(f"key {key_id!r} has no status a keyring publishes")
        if status == "revoked":
            continue
        public = entry.get("public_key")
        if not isinstance(public, str):
            raise KeyringUnreadable(f"key {key_id!r} has no base64 public_key text")
        try:
            keys.append(base64.b64decode(public, validate=True))
        except ValueError:
            raise KeyringUnreadable(f"key {key_id!r} has a public_key that is not base64") from None
    return keys


def configured_keyring():
    """The core's ``ClaimsFileKeyring`` the setting gives, an empty one when it is not
    set, or :class:`KeyringUnreadable`."""
    from mythos_core import claims_file as cf

    document = getattr(settings, SETTING, None)
    if not document:
        return cf.claims_file_keyring((), (), other_roles={})
    try:
        roles = {role: _published_keys(held) for role, held in document["roles"].items()}
        signers, auditors = roles.pop(cf.SIGNER_ROLE, []), roles.pop(cf.AUDITOR_ROLE, [])
        return cf.claims_file_keyring(signers, auditors, other_roles=roles)
    except KeyringUnreadable as exc:
        raise KeyringUnreadable(f"the configured keyring cannot be read: {exc}") from None
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        # The kind of fault only: the document's own text is not repeated.
        raise KeyringUnreadable(f"the configured keyring cannot be read ({type(exc).__name__})") from None
