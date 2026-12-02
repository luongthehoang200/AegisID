"""Envelope encryption for personal data (PII) at rest, plus a blind index for lookups.

Each value gets its own random 256-bit data key (DEK). The value is encrypted with AES-256-GCM under
the DEK, and the DEK is encrypted ("wrapped") under a master key (KEK). Only wrapped DEKs are stored.
This is the AWS KMS GenerateDataKey pattern: in production the KEK stays inside KMS and only
wrap/unwrap calls cross the boundary. Here a local KEK from PII_MASTER_KEY plays that role.

* Rotation: a new master key only re-wraps the small DEKs (rewrap()); the data is not re-encrypted.
  Retired keys stay available for decryption until every row is re-wrapped.
* Binding: each ciphertext is bound to its row and column through AES-GCM associated data, so a
  ciphertext copied into another user's row fails to decrypt instead of showing the wrong email.
* Lookup: encrypted email cannot be searched, so login finds users by a blind index,
  HMAC-SHA256(BLIND_INDEX_KEY, normalized email). The index key is separate from the KEK: leaking it
  lets an attacker test guesses offline but never decrypts anything.
"""

import base64
import binascii
import hashlib
import hmac
import logging
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

log = logging.getLogger(__name__)

_VERSION = "v1"
_NONCE = 12


class PiiDecryptionError(Exception):
    """Wrong key, wrong row/column binding, or a tampered ciphertext."""


def normalize_email(email: str) -> str:
    return email.strip().lower()


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode()


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text.encode())


def parse_key(value: str, name: str) -> bytes:
    try:
        key = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{name} must be base64") from exc
    if len(key) != 32:
        raise ValueError(f"{name} must decode to 32 bytes")
    return key


def generate_key() -> str:
    """A fresh base64 256-bit key, e.g. for PII_MASTER_KEY or BLIND_INDEX_KEY."""
    return base64.b64encode(secrets.token_bytes(32)).decode()


def _key_id(key: bytes) -> str:
    return hashlib.sha256(b"aegisid-kek" + key).hexdigest()[:16]


class PiiVault:
    def __init__(self, master_key: bytes, index_key: bytes, retired_master_keys: tuple[bytes, ...] = ()):
        if master_key == index_key:
            raise ValueError("the blind index key must differ from the master key")
        self._active_kid = _key_id(master_key)
        self._keks = {_key_id(k): AESGCM(k) for k in (*retired_master_keys, master_key)}
        self._index_key = index_key

    @classmethod
    def from_settings(cls, settings, *, allow_ephemeral: bool = True) -> "PiiVault":
        if not settings.pii_master_key or not settings.blind_index_key:
            if not allow_ephemeral:
                raise RuntimeError("PII_MASTER_KEY and BLIND_INDEX_KEY must be set")
            log.warning(
                "PII_MASTER_KEY / BLIND_INDEX_KEY not set: using ephemeral keys. Stored emails become "
                "unreadable after a restart. Development only."
            )
            return cls(secrets.token_bytes(32), secrets.token_bytes(32))
        retired = tuple(
            parse_key(k.strip(), "PII_RETIRED_MASTER_KEYS")
            for k in settings.pii_retired_master_keys.split(",")
            if k.strip()
        )
        return cls(
            parse_key(settings.pii_master_key, "PII_MASTER_KEY"),
            parse_key(settings.blind_index_key, "BLIND_INDEX_KEY"),
            retired,
        )

    # --- blind index ---

    def blind_index(self, email: str) -> str:
        return hmac.new(self._index_key, normalize_email(email).encode(), hashlib.sha256).hexdigest()

    # --- envelope encryption ---

    def encrypt(self, plaintext: str, context: str) -> str:
        """context names the row and column, e.g. "users.email:<user id>"; decrypt must match it."""
        dek = AESGCM.generate_key(bit_length=256)
        nonce = secrets.token_bytes(_NONCE)
        body = nonce + AESGCM(dek).encrypt(nonce, plaintext.encode(), context.encode())
        return f"{_VERSION}:{self._active_kid}:{self._wrap(dek)}:{_b64e(body)}"

    def decrypt(self, token: str, context: str) -> str:
        try:
            version, kid, wrapped, body = token.split(":")
            if version != _VERSION:
                raise PiiDecryptionError("unknown ciphertext version")
            dek = self._unwrap(kid, wrapped)
            raw = _b64d(body)
            return AESGCM(dek).decrypt(raw[:_NONCE], raw[_NONCE:], context.encode()).decode()
        except PiiDecryptionError:
            raise
        except (ValueError, InvalidTag, binascii.Error) as exc:
            raise PiiDecryptionError("cannot decrypt PII value") from exc

    def rewrap(self, token: str) -> str:
        """Re-wraps the data key under the active master key (key rotation). The data is untouched."""
        version, kid, wrapped, body = token.split(":")
        if kid == self._active_kid:
            return token
        return f"{version}:{self._active_kid}:{self._wrap(self._unwrap(kid, wrapped))}:{body}"

    def _wrap(self, dek: bytes) -> str:
        nonce = secrets.token_bytes(_NONCE)
        return _b64e(nonce + self._keks[self._active_kid].encrypt(nonce, dek, b"aegisid-dek"))

    def _unwrap(self, kid: str, wrapped: str) -> bytes:
        kek = self._keks.get(kid)
        if kek is None:
            raise PiiDecryptionError("master key not available")
        raw = _b64d(wrapped)
        try:
            return kek.decrypt(raw[:_NONCE], raw[_NONCE:], b"aegisid-dek")
        except InvalidTag as exc:
            raise PiiDecryptionError("cannot unwrap data key") from exc


def email_context(user_id) -> str:
    return f"users.email:{user_id}"
