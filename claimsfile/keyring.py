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

from django.conf import settings
from mythos_core import claims_file as cf

SETTING = "CLAIMS_FILE_KEYRING"


class KeyringUnreadable(Exception):
    """The configured document is not one this service can read keys from."""


def configured_keyring() -> cf.ClaimsFileKeyring:
    """The keyring the setting gives, an empty one when it is not set, or
    :class:`KeyringUnreadable`."""
    document = getattr(settings, SETTING, None)
    if not document:
        return cf.claims_file_keyring((), (), other_roles={})
    # The one reader of a published keyring's keys. Imported when a document is set, so
    # that without one nothing of it is loaded.
    from assurance.economics.receipt_service import _published_keys

    try:
        roles = {role: _published_keys(held) for role, held in document["roles"].items()}
        signers, auditors = roles.pop(cf.SIGNER_ROLE, []), roles.pop(cf.AUDITOR_ROLE, [])
        return cf.claims_file_keyring(signers, auditors, other_roles=roles)
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        # The kind of fault only: the document's own text is not repeated.
        raise KeyringUnreadable(f"the configured keyring cannot be read ({type(exc).__name__})") from None
