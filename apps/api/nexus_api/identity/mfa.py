"""The second proof at sign-in: the 6-digit code from a phone app (TOTP), the recovery codes for a lost phone, and the
slow reset an admin can start for somebody else.

Phone and server share a secret and both compute the code from it and the current time (RFC 6238). Whoever reads that
secret can make codes forever, so it is stored encrypted with NEXUS_MFA_KEY, which is never in the database.
Why some permissions need this and others do not: see decision D-03 in docs/SECURITY_DECISIONS.md.
"""
import base64
import hashlib
import hmac
import os
import re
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
WINDOW = 1  # phone clocks drift, so the code before and the code after the current one are fine too
RECOVERY_CODES = 10
ISSUER = "NEXUS AI"
RESET_DELAY_HOURS = 24  # time for the owner of the account to notice a reset they did not ask for
CONFIRMATION = re.compile(r"^[A-Z0-9_]{4,40}$")  # a ticket number, because free text may not enter the audit log


def totp(secret: bytes, step: int, digits: int = DIGITS, algorithm: str = "sha1") -> str:
    """The code for one 30-second step. The RFC picks 4 bytes out of the HMAC at a place the HMAC itself names."""
    mac = hmac.new(secret, struct.pack(">Q", step), algorithm).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10 ** digits).zfill(digits)


def encrypt_secret(key: bytes, user_id: uuid.UUID, secret: bytes) -> bytes:
    """nonce (12 bytes) + tag (16) + ciphertext. The user id is mixed into the tag, so somebody with write access to
    the table cannot copy their own secret onto another user's row."""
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
    """People type these from paper: small letters, spaces or missing dashes are all fine."""
    return "".join(ch for ch in (code or "").upper() if ch.isascii() and ch.isalnum())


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


class MfaService(SessionService):
    def __init__(self, password: str | None = None, mfa_key: bytes | None = None, clock=time.time, audit_keys=None):
        super().__init__(password, audit_keys)
        self._mfa_key = mfa_key
        self._clock = clock  # tests pass a clock they can turn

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
        """The time step this code belongs to, or None if it is wrong or not newer than the last accepted one.

        Only a check. The caller must store the step with an UPDATE that repeats `last_used_step < step`: that
        statement is what stops two requests from using the same code at the same moment."""
        # isdigit() alone also accepts digits of other scripts, and compare_digest() below crashes on those.
        if not isinstance(code, str) or len(code) != DIGITS or not (code.isascii() and code.isdigit()):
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

    # Who is who
    def profile(self, info) -> tuple[str, str]:
        """Email and organisation name of the signed-in person."""
        with self._conn() as c:
            return c.execute("SELECT u.email, t.name FROM users u, tenants t WHERE u.id = %s AND t.id = %s",
                             (info.user_id, info.tenant_id)).fetchone()

    def emails_in(self, tenant_id: uuid.UUID, user_ids) -> dict:
        """user id -> email, only for members of this tenant. The role nexus_auth can read every tenant, so nothing
        but the join on memberships keeps other organisations out."""
        with self._conn() as c:
            return dict(c.execute("SELECT u.id, u.email FROM users u JOIN memberships m ON m.user_id = u.id "
                                  "WHERE m.tenant_id = %s AND u.id = ANY(%s)",
                                  (tenant_id, [u for u in user_ids if u])).fetchall())

    def list_members(self, actor_session: str) -> list[dict]:
        """The people in the admin's own organisation, at most 500."""
        actor = self.authorize(actor_session, "user.manage")
        with self._conn() as c:
            rows = c.execute(
                "SELECT u.id, u.email, m.role, u.status, coalesce(f.status = 'ACTIVE', false), r.id, r.effective_at "
                "FROM memberships m JOIN users u ON u.id = m.user_id LEFT JOIN mfa_factors f ON f.user_id = u.id "
                "LEFT JOIN mfa_resets r ON r.target_user_id = u.id AND r.tenant_id = m.tenant_id "
                "AND r.status = 'PENDING' WHERE m.tenant_id = %s ORDER BY u.email LIMIT 500",
                (actor.tenant_id,)).fetchall()
        return [{"user_id": r[0], "email": r[1], "role": r[2], "status": r[3], "mfa": r[4], "reset_id": r[5],
                 "reset_effective_at": r[6], "you": r[0] == actor.user_id} for r in rows]

    # Setting up a phone
    def begin_enrollment(self, raw: str) -> tuple[str, str]:
        """A fresh secret as (text to type, link for the QR code). Shown this one time only.

        Asking again replaces a secret that was never confirmed. An active phone is never replaced here, otherwise a
        stolen password would be enough to swap it. A password session is enough for the very first phone, which is a
        known weak point (docs/PROJECT_STATUS.md)."""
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
        """The first right code proves that the phone has the secret and switches it on. Returns the new session and
        the recovery codes in clear, which cannot be read again later. Older recovery codes stop working."""
        info = self._session(raw)
        codes = [new_recovery_code() for _ in range(RECOVERY_CODES)]
        with self._conn() as c, c.transaction():
            # Locked, so that asking for a new QR code in another window cannot swap the secret after the check.
            c.execute("SELECT 1 FROM mfa_factors WHERE user_id = %s FOR UPDATE", (info.user_id,))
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

    # The second step of signing in
    def verify_totp(self, raw: str, code: str) -> str:
        """Swap a password-only session for a new one that counts as verified. The old one ends, so a session id that
        leaked before this step is worth nothing afterwards.

        The new session also forgets a recent reauthenticate(). Where both are needed, do the code first."""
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
        """For a lost phone. The code is spent, the phone is switched off and every session ends. The new session has
        only the rights that need no phone code, until a new phone is set up."""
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

    # Reset by somebody else, for a user who lost both the phone and the recovery codes
    def _close_factor(self, c, user_id: uuid.UUID) -> None:
        c.execute("UPDATE mfa_factors SET status = 'REVOKED' WHERE user_id = %s", (user_id,))
        c.execute("UPDATE recovery_codes SET used_at = now() WHERE user_id = %s AND used_at IS NULL", (user_id,))

    def request_mfa_reset(self, actor_session: str, target_user_id: uuid.UUID) -> uuid.UUID:
        """Starts a reset that takes effect a day later. The admin must have given password and code just now, and can
        never do it for themselves: that would turn a hijacked admin session into a way around the phone code."""
        actor = self.authorize(actor_session, "user.manage", fresh=True)
        if actor.user_id == target_user_id:
            raise IdentityError("FORBIDDEN")
        with self._conn() as c, c.transaction():
            if not c.execute("SELECT 1 FROM memberships WHERE tenant_id = %s AND user_id = %s",
                             (actor.tenant_id, target_user_id)).fetchone():
                raise IdentityError("NOT_A_MEMBER")
            row = c.execute(
                "INSERT INTO mfa_resets (tenant_id, target_user_id, requested_by, effective_at) "
                "VALUES (%s, %s, %s, now() + make_interval(hours => %s)) "
                "ON CONFLICT (target_user_id) WHERE status = 'PENDING' DO NOTHING RETURNING id",
                (actor.tenant_id, target_user_id, actor.user_id, RESET_DELAY_HOURS)).fetchone()
            if row is None:
                raise IdentityError("RESET_PENDING")
            self._event(c, "MFA_RESET_REQUESTED", target_user_id, "USER_AND_ORG_ADMINS")
            self._audit(c, actor.tenant_id, "MFA_RESET_REQUESTED", actor_id=actor.user_id, target_type="user",
                        target_id=target_user_id, payload={"reset": row[0]})
        return row[0]

    def cancel_mfa_reset(self, session: str, reset_id: uuid.UUID) -> None:
        """For the user it is about, or an Org Admin who passed the phone code."""
        info = self._session(session)
        with self._conn() as c, c.transaction():
            row = c.execute("SELECT tenant_id, target_user_id, status FROM mfa_resets WHERE id = %s FOR UPDATE",
                            (reset_id,)).fetchone()
            if row is None or row[0] != info.tenant_id:
                raise IdentityError("NOT_FOUND")
            if info.user_id != row[1]:
                self.authorize(session, "user.manage")
            if row[2] != "PENDING":
                raise IdentityError("RESET_CLOSED")
            c.execute("UPDATE mfa_resets SET status = 'CANCELLED', closed_by = %s, closed_at = now() WHERE id = %s",
                      (info.user_id, reset_id))
            self._event(c, "MFA_RESET_CANCELLED", row[1], "USER_AND_ORG_ADMINS")
            self._audit(c, info.tenant_id, "MFA_RESET_CANCELLED", actor_id=info.user_id, target_type="user",
                        target_id=row[1], payload={"reset": reset_id})

    def complete_due_mfa_resets(self) -> int:
        """The scheduler calls this every minute, for all tenants at once. Returns how many resets took effect."""
        with self._conn() as c, c.transaction():
            due = c.execute("UPDATE mfa_resets SET status = 'COMPLETED', closed_at = now() "
                            "WHERE status = 'PENDING' AND effective_at <= now() RETURNING id, tenant_id, target_user_id").fetchall()
            for reset_id, tenant_id, user_id in due:
                self._close_factor(c, user_id)
                self._event(c, "MFA_RESET_COMPLETED", user_id, "USER_AND_ORG_ADMINS")
                self._audit(c, tenant_id, "MFA_RESET_COMPLETED", target_type="user", target_id=user_id,
                            payload={"reset": reset_id})
        for _, _, user_id in due:
            self.revoke_all_for_user(user_id, "MFA_RESET")
        return len(due)

    def platform_mfa_reset(self, tenant_id: uuid.UUID, user_id: uuid.UUID, admin_confirmation: str,
                           owner_confirmation: str) -> None:
        """For an organisation whose only Org Admin lost the phone: nobody else there could start the normal reset.
        It works at once, so it exists only on the command line (tools/platform_mfa_reset.py) and needs two written
        confirmations, whose references go into the audit log."""
        for ref in (admin_confirmation, owner_confirmation):
            if not isinstance(ref, str) or not CONFIRMATION.match(ref):
                raise IdentityError("CONFIRMATION_REQUIRED")
        if admin_confirmation == owner_confirmation:
            raise IdentityError("CONFIRMATION_REQUIRED")  # one person signing twice is not two confirmations
        with self._conn() as c, c.transaction():
            admins = [r[0] for r in c.execute(
                "SELECT m.user_id FROM memberships m JOIN users u ON u.id = m.user_id AND u.status = 'active' "
                "WHERE m.tenant_id = %s AND m.role = 'ORG_ADMIN'", (tenant_id,))]
            if admins != [user_id]:
                raise IdentityError("NOT_SOLE_ADMIN")  # somebody else can start the normal reset
            c.execute("UPDATE mfa_resets SET status = 'CANCELLED', closed_at = now() "
                      "WHERE target_user_id = %s AND status = 'PENDING'", (user_id,))
            self._close_factor(c, user_id)
            self._event(c, "MFA_RESET_COMPLETED", user_id, "USER_AND_ORG_ADMINS")
            self._audit(c, tenant_id, "PLATFORM_MFA_RESET", target_type="user", target_id=user_id,
                        payload={"admin_confirmation": admin_confirmation, "owner_confirmation": owner_confirmation})
        self.revoke_all_for_user(user_id, "MFA_RESET")
