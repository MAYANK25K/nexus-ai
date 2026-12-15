"""TOTP MFA and recovery codes (MFA-01 to MFA-04, AUTH-03; Decision D-03).

- TOTP is RFC 6238 (HMAC-SHA1, 6 digits, 30 s steps), written on the standard library so no new dependency.
- The TOTP secret is stored only AES-GCM encrypted, with a key from NEXUS_MFA_KEY (outside the database). The user id
  is bound in as associated data, so one user's ciphertext cannot be copied onto another user.
- A code is accepted at most once: the highest accepted time step is stored and must strictly increase.
- Recovery codes have 100 random bits and are stored as SHA-256 only. One use revokes every session, revokes the
  TOTP factor (so flagged permissions stop working until a new TOTP is enrolled) and records an event.
"""
import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
import uuid
from urllib.parse import quote

# bandit confuses pycryptodome (maintained) with the dead pyCrypto package
from Crypto.Cipher import AES  # nosec B413

from nexus_api.identity.service import IdentityError
from nexus_api.identity.sessions import SessionService

STEP_SECONDS = 30
DIGITS = 6
WINDOW = 1  # accept one step of clock drift either side
RECOVERY_CODES = 10
ISSUER = "NEXUS AI"


# ---- pure helpers ---------------------------------------------------------------------------------------------
def totp(secret: bytes, step: int, digits: int = DIGITS, algorithm: str = "sha1") -> str:
    mac = hmac.new(secret, struct.pack(">Q", step), algorithm).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10 ** digits).zfill(digits)


def encrypt_secret(key: bytes, user_id: uuid.UUID, secret: bytes) -> bytes:
    nonce = secrets.token_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(user_id.bytes)
    ct, tag = cipher.encrypt_and_digest(secret)
    return nonce + tag + ct


def decrypt_secret(key: bytes, user_id: uuid.UUID, blob: bytes) -> bytes:
    """Raises ValueError if the key is wrong, the blob was changed, or it belongs to another user."""
    blob = bytes(blob)
    cipher = AES.new(key, AES.MODE_GCM, nonce=blob[:12])
    cipher.update(user_id.bytes)
    return cipher.decrypt_and_verify(blob[28:], blob[12:28])


def new_recovery_code() -> str:
    raw = base64.b32encode(secrets.token_bytes(13)).decode()[:20]  # 20 base32 characters = 100 bits
    return "-".join(raw[i:i + 5] for i in range(0, 20, 5))


def normalize_recovery_code(code: str) -> str:
    return "".join(ch for ch in (code or "").upper() if ch.isalnum())


def recovery_digest(code: str) -> str:
    return hashlib.sha256(normalize_recovery_code(code).encode("ascii")).hexdigest()


def load_key() -> bytes:
    value = os.environ.get("NEXUS_MFA_KEY", "")
    try:
        key = bytes.fromhex(value)
    except ValueError:
        key = b""
    if len(key) != 32:
        raise RuntimeError("NEXUS_MFA_KEY must be 64 hex characters (a 32-byte key)")
    return key


# ---- service --------------------------------------------------------------------------------------------------
class MfaService(SessionService):
    def __init__(self, password: str | None = None, mfa_key: bytes | None = None, clock=time.time, audit_keys=None):
        super().__init__(password, audit_keys)
        self._mfa_key = mfa_key
        self._clock = clock  # replaceable in tests

    def _key(self) -> bytes:
        if self._mfa_key is None:
            self._mfa_key = load_key()
        if len(self._mfa_key) != 32:
            raise RuntimeError("MFA key must be 32 bytes")
        return self._mfa_key

    def _session(self, raw: str):
        info = self.validate(raw)
        if info is None:
            raise IdentityError("SESSION_INVALID")
        return info

    def _event(self, c, kind: str, user_id: uuid.UUID, notify: str) -> None:
        c.execute("INSERT INTO identity_events (kind, user_id, notify) VALUES (%s, %s, %s)", (kind, user_id, notify))

    def _matching_step(self, c, user_id: uuid.UUID, code: str, status: str) -> int | None:
        """The time step this code belongs to, if it is right and newer than the last accepted one. Does not consume."""
        if not isinstance(code, str) or len(code) != DIGITS or not code.isdigit():
            return None
        row = c.execute("SELECT secret_enc, last_used_step FROM mfa_factors WHERE user_id = %s AND status = %s",
                        (user_id, status)).fetchone()
        if not row:
            return None
        secret = decrypt_secret(self._key(), user_id, row[0])
        now = int(self._clock()) // STEP_SECONDS
        found = None
        for step in range(now - WINDOW, now + WINDOW + 1):
            if hmac.compare_digest(totp(secret, step), code) and step > row[1] and found is None:
                found = step
        return found

    def mfa_enrolled(self, user_id: uuid.UUID) -> bool:
        with self._conn() as c:
            return c.execute("SELECT 1 FROM mfa_factors WHERE user_id = %s AND status = 'ACTIVE'", (user_id,)).fetchone() is not None

    # ---- enrollment ----------------------------------------------------------------------------------------
    def begin_enrollment(self, raw: str) -> tuple[str, str]:
        """Returns (base32 secret, otpauth URI) to show ONCE as a QR code. Refused while an ACTIVE factor exists."""
        info = self._session(raw)
        secret = secrets.token_bytes(20)
        with self._conn() as c:
            email = c.execute("SELECT email FROM users WHERE id = %s", (info.user_id,)).fetchone()[0]
            row = c.execute(
                "INSERT INTO mfa_factors (user_id, secret_enc, status) VALUES (%s, %s, 'PENDING') "
                "ON CONFLICT (user_id) DO UPDATE SET secret_enc = EXCLUDED.secret_enc, status = 'PENDING', "
                "activated_at = NULL, last_used_step = 0, created_at = now() WHERE mfa_factors.status <> 'ACTIVE' "
                "RETURNING user_id", (info.user_id, encrypt_secret(self._key(), info.user_id, secret))).fetchone()
        if not row:
            raise IdentityError("MFA_ALREADY_ENROLLED")
        b32 = base64.b32encode(secret).decode().rstrip("=")
        uri = (f"otpauth://totp/{quote(ISSUER)}:{quote(email)}?secret={b32}&issuer={quote(ISSUER)}"
               f"&digits={DIGITS}&period={STEP_SECONDS}")
        return b32, uri

    def confirm_enrollment(self, raw: str, code: str) -> tuple[str, list[str]]:
        """Activate the pending factor with a first code. Returns (new MFA-verified session, recovery codes shown ONCE).

        Older recovery codes stop working. The session rotates (SESS-01)."""
        info = self._session(raw)
        codes = [new_recovery_code() for _ in range(RECOVERY_CODES)]
        with self._conn() as c, c.transaction():
            step = self._matching_step(c, info.user_id, code, "PENDING")
            if step is None or c.execute(
                    "UPDATE mfa_factors SET status = 'ACTIVE', activated_at = now(), last_used_step = %s "
                    "WHERE user_id = %s AND status = 'PENDING' AND last_used_step < %s", (step, info.user_id, step)).rowcount != 1:
                raise IdentityError("MFA_INVALID")
            c.execute("UPDATE recovery_codes SET used_at = now() WHERE user_id = %s AND used_at IS NULL", (info.user_id,))
            for rc in codes:
                c.execute("INSERT INTO recovery_codes (user_id, code_hash) VALUES (%s, %s)", (info.user_id, recovery_digest(rc)))
            self._event(c, "MFA_ENROLLED", info.user_id, "USER")
            self._audit(c, info.tenant_id, "MFA_ENROLLED", actor_id=info.user_id, target_type="user", target_id=info.user_id)
        self.revoke(raw, "MFA_ENROLLED")
        return self._new_session(info.user_id, info.tenant_id, mfa_verified=True), codes

    # ---- sign-in second step -------------------------------------------------------------------------------
    def verify_totp(self, raw: str, code: str) -> str:
        """Check a TOTP code and return a NEW session that counts as MFA-verified (SESS-01). Each code works once."""
        info = self._session(raw)
        with self._conn() as c, c.transaction():
            step = self._matching_step(c, info.user_id, code, "ACTIVE")
            if step is None or c.execute(
                    "UPDATE mfa_factors SET last_used_step = %s WHERE user_id = %s AND status = 'ACTIVE' AND last_used_step < %s",
                    (step, info.user_id, step)).rowcount != 1:
                raise IdentityError("MFA_INVALID")
            self._audit(c, info.tenant_id, "MFA_VERIFIED", actor_id=info.user_id, target_type="user", target_id=info.user_id)
        self.revoke(raw, "MFA_VERIFIED")
        return self._new_session(info.user_id, info.tenant_id, mfa_verified=True)

    def use_recovery_code(self, raw: str, code: str) -> str:
        """Single use (MFA-03). Revokes ALL sessions and the TOTP factor, records an event for the user and Org Admins,
        and returns a new session that is NOT MFA-verified: flagged permissions stay off until a new TOTP is enrolled."""
        info = self._session(raw)
        if len(normalize_recovery_code(code)) != 20:
            raise IdentityError("MFA_INVALID")
        with self._conn() as c, c.transaction():
            used = c.execute("UPDATE recovery_codes SET used_at = now() WHERE user_id = %s AND code_hash = %s AND used_at IS NULL "
                             "RETURNING id", (info.user_id, recovery_digest(code))).fetchone()
            if not used:
                raise IdentityError("MFA_INVALID")
            c.execute("UPDATE mfa_factors SET status = 'REVOKED' WHERE user_id = %s", (info.user_id,))
            self._event(c, "RECOVERY_CODE_USED", info.user_id, "USER_AND_ORG_ADMINS")
            self._audit(c, info.tenant_id, "RECOVERY_CODE_USED", actor_id=info.user_id, target_type="user",
                        target_id=info.user_id, payload={"factor": "REVOKED"})
        self.revoke_all_for_user(info.user_id, "RECOVERY_CODE_USED")
        return self.create_session(info.user_id, info.tenant_id)
