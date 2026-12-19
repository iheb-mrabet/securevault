"""Security primitives. Only well-known crypto primitives; no home-made ciphers."""
import base64
import hashlib
import hmac
import json
import re
import secrets
from datetime import datetime, timezone

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PASSWORD_HASHER = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1, hash_len=32, salt_len=16, type=Type.ID)
USERNAME_RE = re.compile(r"^[a-z][a-z0-9_.-]{2,29}$")


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def good_password(pw: str) -> bool:
    return 12 <= len(pw) <= 128 and any(c.isalpha() for c in pw) and any(c.isdigit() for c in pw)


def hash_password(pw: str) -> str:
    return PASSWORD_HASHER.hash(pw)


def password_matches(hash_value: str, candidate: str) -> bool:
    try:
        return PASSWORD_HASHER.verify(hash_value, candidate)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def opaque_digest(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def new_token() -> str:
    return secrets.token_urlsafe(32)


def canonical_json(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def encrypt_note(key: bytes, title: str, body: str, owner_id: int) -> tuple[bytes, bytes]:
    nonce = secrets.token_bytes(12)
    content = canonical_json({"title": title, "body": body})
    return nonce, AESGCM(key).encrypt(nonce, content, f"owner:{owner_id}".encode())


def decrypt_note(key: bytes, nonce: bytes, blob: bytes, owner_id: int) -> dict:
    plaintext = AESGCM(key).decrypt(nonce, blob, f"owner:{owner_id}".encode())
    result = json.loads(plaintext.decode("utf-8"))
    if not isinstance(result, dict) or set(result) != {"title", "body"}:
        raise ValueError("Invalid note payload")
    return result


def sign_export(hmac_key: bytes, data: dict) -> str:
    return hmac.new(hmac_key, canonical_json(data), hashlib.sha256).hexdigest()


def verify_export(hmac_key: bytes, obj: dict) -> bool:
    if not isinstance(obj, dict) or set(obj) != {"payload", "hmac_sha256"}:
        return False
    if not isinstance(obj["payload"], dict) or not isinstance(obj["hmac_sha256"], str):
        return False
    if not re.fullmatch(r"[0-9a-f]{64}", obj["hmac_sha256"]):
        return False
    expected = sign_export(hmac_key, obj["payload"])
    return hmac.compare_digest(expected, obj["hmac_sha256"])


def decode_key(text: str, label: str) -> bytes:
    try:
        raw = base64.urlsafe_b64decode(text.encode("ascii"))
    except Exception as exc:
        raise ValueError(f"Invalid base64 for {label}") from exc
    if len(raw) != 32:
        raise ValueError(f"{label} must contain exactly 32 random bytes")
    return raw
