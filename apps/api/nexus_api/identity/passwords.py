"""Password hashing with Argon2id, which is slow and needs a lot of memory on purpose: a thief with the user table can
then try only a few passwords per second instead of billions."""
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

MIN_LENGTH = 12
MAX_LENGTH = 128  # without a limit, a huge "password" would keep the CPU busy

_hasher = PasswordHasher()  # the library's defaults: 64 MiB of memory, 3 passes, 4 lanes, random salt per password


class WeakPassword(ValueError):
    """The text is a code such as PASSWORD_TOO_SHORT, never the password itself."""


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
    """True if the hash was made with other cost settings than today's. Login then replaces it."""
    return hasher.check_needs_rehash(stored_hash)


# Checked when the email is unknown. Without it, a fast "no" would tell a stranger which emails have an account.
DUMMY_HASH = _hasher.hash("dummy-password-for-unknown-accounts")
