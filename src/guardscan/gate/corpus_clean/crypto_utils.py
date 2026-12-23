import hashlib
import hmac
import secrets
import zlib


def sign(key: bytes, message: bytes) -> str:
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def new_token() -> str:
    return secrets.token_urlsafe(32)


def unpack(blob: bytes) -> bytes:
    return zlib.decompress(blob)
