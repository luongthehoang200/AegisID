import base64
import hashlib
import json
import logging
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from app.config import Settings

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class SigningKey:
    private_key: rsa.RSAPrivateKey
    public_key: rsa.RSAPublicKey
    kid: str

    def jwks(self) -> dict:
        """Public key only, so other services can verify AegisID tokens locally."""
        jwk = RSAAlgorithm.to_jwk(self.public_key, as_dict=True)
        jwk.update(kid=self.kid, use="sig", alg="RS256")
        return {"keys": [jwk]}


def load_signing_key(settings: Settings) -> SigningKey:
    if settings.jwt_private_key_path:
        key = serialization.load_pem_private_key(Path(settings.jwt_private_key_path).read_bytes(), password=None)
        if not isinstance(key, rsa.RSAPrivateKey):
            raise ValueError("JWT signing key must be an RSA private key")
    else:
        log.warning(
            "No JWT signing key configured: generating an ephemeral RSA key. "
            "Tokens will not survive a restart and instances will not share keys. Dev only."
        )
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = key.public_key()
    return SigningKey(private_key=key, public_key=public, kid=_thumbprint(public))


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _thumbprint(public: rsa.RSAPublicKey) -> str:
    """RFC 7638 JWK thumbprint: a stable key id, so keys can rotate without breaking verifiers."""
    nums = public.public_numbers()

    def as_b64(n: int) -> str:
        return _b64(n.to_bytes((n.bit_length() + 7) // 8, "big"))

    canonical = json.dumps({"e": as_b64(nums.e), "kty": "RSA", "n": as_b64(nums.n)}, separators=(",", ":"), sort_keys=True)
    return _b64(hashlib.sha256(canonical.encode()).digest())
