from __future__ import annotations

import asyncio
from functools import lru_cache
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHash, VerificationError, VerifyMismatchError

_PASSWORD_HASHER = PasswordHasher()
_COMMON_PASSWORDS_PATH = Path(__file__).resolve().parent / "common_passwords.txt"
# Dummy hash used to equalize timing when login email is unknown.
_DUMMY_PASSWORD_HASH = _PASSWORD_HASHER.hash("dummy-password-for-timing")


@lru_cache(maxsize=1)
def _common_passwords() -> set[str]:
    passwords: set[str] = set()
    if not _COMMON_PASSWORDS_PATH.exists():
        return passwords
    for line in _COMMON_PASSWORDS_PATH.read_text(encoding="utf-8").splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        passwords.add(value.lower())
    return passwords


def _is_repeated_character(password: str) -> bool:
    return len(password) > 0 and len(set(password.lower())) == 1


def _is_repeated_substring(password: str) -> bool:
    value = password.lower()
    n = len(value)
    for size in range(1, n // 2 + 1):
        if n % size == 0 and value[:size] * (n // size) == value:
            return True
    return False


def validate_password(password: str) -> list[str]:
    errors: list[str] = []
    if len(password) < 12:
        errors.append("Password must be at least 12 characters.")
    if len(password) > 128:
        errors.append("Password must be at most 128 characters.")
    lowered = password.lower()
    if _is_repeated_character(lowered) or _is_repeated_substring(lowered):
        errors.append("Password is too common.")
    elif lowered in _common_passwords():
        errors.append("Password is too common.")
    return errors


def hash_password_sync(password: str) -> str:
    return _PASSWORD_HASHER.hash(password)


def verify_password_sync(password_hash: str, password: str) -> tuple[bool, bool]:
    try:
        ok = _PASSWORD_HASHER.verify(password_hash, password)
        return ok, _PASSWORD_HASHER.check_needs_rehash(password_hash)
    except (VerifyMismatchError, VerificationError, InvalidHash):
        return False, False


def verify_dummy_password_sync(password: str) -> None:
    try:
        _PASSWORD_HASHER.verify(_DUMMY_PASSWORD_HASH, password)
    except (VerifyMismatchError, VerificationError, InvalidHash):
        return


async def hash_password(password: str) -> str:
    return await asyncio.to_thread(hash_password_sync, password)


async def verify_password(password_hash: str, password: str) -> tuple[bool, bool]:
    return await asyncio.to_thread(verify_password_sync, password_hash, password)


async def verify_dummy_password(password: str) -> None:
    await asyncio.to_thread(verify_dummy_password_sync, password)
