"""Utilidades de seguridad: hash de contraseñas y tokens JWT (versión CORREGIDA)."""
import hashlib
import hmac
import os
import secrets
import time

import jwt

ALGORITHM = "HS256"
TOKEN_TTL_SECONDS = 900  # 15 minutos

# El secreto se lee del entorno. Si no existe se genera uno aleatorio por proceso
# (los tokens dejan de ser válidos al reiniciar, lo cual es un fallo seguro).
JWT_SECRET = os.environ.get("APP_JWT_SECRET") or secrets.token_urlsafe(48)


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return salt.hex() + "$" + digest.hex()


def verify_password(password: str, stored: str) -> bool:
    salt_hex, digest_hex = stored.split("$")
    candidate = hash_password(password, bytes.fromhex(salt_hex)).split("$")[1]
    return hmac.compare_digest(candidate, digest_hex)


def create_token(user_id: int, role: str) -> str:
    now = int(time.time())
    payload = {"sub": str(user_id), "role": role, "iat": now, "exp": now + TOKEN_TTL_SECONDS}
    return jwt.encode(payload, JWT_SECRET, algorithm=ALGORITHM)


def decode_token(token: str) -> dict:
    # algorithms fijo: evita aceptar "none" o cambios de algoritmo
    return jwt.decode(token, JWT_SECRET, algorithms=[ALGORITHM], options={"require": ["exp", "sub"]})
