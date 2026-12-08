"""Password hashing with Argon2id. Plain passwords are never stored, logged or returned."""
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

MIN_LENGTH = 12
MAX_LENGTH = 128  # a cap stops someone sending a huge "password" to burn our CPU

_hasher = PasswordHasher()  # library defaults are Argon2id with sensible cost settings


class WeakPassword(ValueError):
    """Carries a code only (never the password)."""


def check_policy(password: str) -> None:
    if not isinstance(password, str) or len(password) < MIN_LENGTH:
        raise WeakPassword("PASSWORD_TOO_SHORT")
    if len(password) > MAX_LENGTH:
        raise WeakPassword("PASSWORD_TOO_LONG")


def hash_password(password: str, hasher: PasswordHasher = _hasher) -> str:
    check_policy(password)
    return hasher.hash(password)


def verify_password(stored_hash: str, password: str, hasher: PasswordHasher = _hasher) -> bool:
    if not isinstance(password, str) or len(password) > MAX_LENGTH:
        return False
    try:
        return hasher.verify(stored_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def needs_rehash(stored_hash: str, hasher: PasswordHasher = _hasher) -> bool:
    return hasher.check_needs_rehash(stored_hash)


# A real hash of a random value, computed once. Used when the email is unknown so the work done is the same.
DUMMY_HASH = _hasher.hash("dummy-password-for-unknown-accounts")
