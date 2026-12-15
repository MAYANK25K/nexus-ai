"""Approval requests for proposed actions (Phase 2b; APR-01 to 03, 05 to 08, 11, 12; MFA-06; decision D-24).

An action is {tool, args, environment, target_id, risk} (plus an optional tool_version). The approval binds the tenant,
the approval id, the expiry and the canonical action in one SHA-256 (action_hash). An approver decides on a hash they
were shown; the executor later presents the action it is about to run, and it is accepted only if it hashes to the
same value, once (consume).

Rules, in the order they are checked when deciding:
- another tenant's approval does not exist here: NOT_FOUND, the same as a missing id, plus an audit event (APR-08);
- PRODUCTION needs approval.decide.production, NONPROD needs approval.decide.nonprod, both flagged for MFA (APR-07);
- the requester never decides their own request (APR-06; also a CHECK in the database);
- only a PENDING request can be decided (APR-03, APR-12); a PENDING request past its expiry becomes EXPIRED (APR-02);
- HIGH and CRITICAL need a TOTP check in the last 5 minutes, else MFA_REQUIRED (MFA-06);
- the presented hash must equal the stored one, and the stored action must still hash to it (APR-01).

Data is read and written as nexus_app under forced row-level security, with the tenant set inside the transaction.
Every request, decision, refusal and use writes an audit event in the same transaction. Refusals are committed (so
the audit event stays) and then raised as ApprovalError with a stable code.
"""
import hashlib
import hmac
import os
import re
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta

from db.conn import connect
from nexus_api.audit import chain as audit
from nexus_api.identity.service import IdentityError
from nexus_api.identity.sessions import SessionInfo, SessionService

DECIDE_PERMISSION = {"NONPROD": "approval.decide.nonprod", "PRODUCTION": "approval.decide.production"}
RISKS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
FRESH_MFA_RISKS = frozenset({"HIGH", "CRITICAL"})  # MFA-06: TOTP within sessions.FRESH_MINUTES
DEFAULT_EXPIRY_MINUTES = 30  # D-24
MAX_EXPIRY_MINUTES = 24 * 60
MAX_ACTION_BYTES = 16 * 1024
MAX_DEPTH = 8
HASH_DOMAIN = b"nexus-approval-v1|"

TOOL = re.compile(r"^[a-z][a-z0-9_.-]{0,79}$")
TOOL_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.+-]{0,39}$")
TARGET = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,199}$")
ARG_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
REQUIRED_KEYS = frozenset({"tool", "args", "environment", "target_id", "risk"})
OPTIONAL_KEYS = frozenset({"tool_version"})


class ApprovalError(IdentityError):
    """A stable code only: NOT_FOUND, FORBIDDEN, MFA_REQUIRED, SESSION_INVALID, SELF_APPROVAL, NOT_PENDING, EXPIRED,
    HASH_MISMATCH, NOT_APPROVED, ALREADY_CONSUMED, NOT_CONSUMED, ACTION_INVALID, EXPIRY_INVALID."""


@dataclass(frozen=True)
class Approval:
    id: uuid.UUID
    tenant_id: uuid.UUID
    requested_by: uuid.UUID
    action: dict
    action_hash: str
    risk: str
    environment: str
    status: str
    expires_at: datetime
    decided_by: uuid.UUID | None
    decided_at: datetime | None
    consumed_at: datetime | None


# ---- canonical action and its hash (pure functions) -------------------------------------------------------------
def _check_value(value, depth: int) -> None:
    if depth > MAX_DEPTH:
        raise ApprovalError("ACTION_INVALID")
    if value is None or isinstance(value, bool | int):
        return
    if isinstance(value, str):
        if "\x00" in value:  # PostgreSQL jsonb cannot store it, so the stored action would differ
            raise ApprovalError("ACTION_INVALID")
        return
    if isinstance(value, list):
        for item in value:
            _check_value(item, depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not ARG_KEY.match(key):
                raise ApprovalError("ACTION_INVALID")
            _check_value(item, depth + 1)
        return
    raise ApprovalError("ACTION_INVALID")  # floats, bytes, objects: no ambiguous encodings in a signed value


def validate_action(action) -> dict:
    """Return the action if it is well formed, else raise ACTION_INVALID. Nothing is coerced or dropped."""
    if not isinstance(action, dict) or not REQUIRED_KEYS <= set(action) or set(action) - REQUIRED_KEYS - OPTIONAL_KEYS:
        raise ApprovalError("ACTION_INVALID")
    if not isinstance(action["tool"], str) or not TOOL.match(action["tool"]):
        raise ApprovalError("ACTION_INVALID")
    if "tool_version" in action and not (isinstance(action["tool_version"], str)
                                         and TOOL_VERSION.match(action["tool_version"])):
        raise ApprovalError("ACTION_INVALID")
    if action["environment"] not in DECIDE_PERMISSION or action["risk"] not in RISKS:
        raise ApprovalError("ACTION_INVALID")
    if not isinstance(action["target_id"], str) or not TARGET.match(action["target_id"]):
        raise ApprovalError("ACTION_INVALID")
    if not isinstance(action["args"], dict):
        raise ApprovalError("ACTION_INVALID")
    _check_value(action["args"], 1)
    if len(audit.canonical(action)) > MAX_ACTION_BYTES:
        raise ApprovalError("ACTION_INVALID")
    return action


def action_hash(tenant_id: uuid.UUID, approval_id: uuid.UUID, expires_at: datetime, action: dict) -> str:
    """SHA-256 over the canonical JSON of the action, bound to tenant, approval id and expiry."""
    bound = {"tenant_id": str(tenant_id), "approval_id": str(approval_id), "expires_at": audit._ts(expires_at),
             "action": validate_action(action)}
    return hashlib.sha256(HASH_DOMAIN + audit.canonical(bound)).hexdigest()


def same_hash(a: str, b: str) -> bool:
    return isinstance(a, str) and isinstance(b, str) and bool(SHA256_HEX.match(a)) and hmac.compare_digest(a, b)


def _as_uuid(value) -> uuid.UUID | None:
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError):
        return None


# Fixed statements only (no SQL is built from strings at run time). The last column says whether it has expired.
SELECT_PLAIN = ("SELECT id, tenant_id, requested_by, action, action_hash, risk, environment, status, expires_at, "
                "decided_by, decided_at, consumed_at, expires_at <= now() FROM approval_requests WHERE id = %s")
SELECT_LOCKED = ("SELECT id, tenant_id, requested_by, action, action_hash, risk, environment, status, expires_at, "
                 "decided_by, decided_at, consumed_at, expires_at <= now() FROM approval_requests WHERE id = %s "
                 "FOR UPDATE")
INSERT = ("INSERT INTO approval_requests (id, tenant_id, requested_by, action, action_hash, risk, environment, "
          "expires_at) VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s) "
          "RETURNING id, tenant_id, requested_by, action, action_hash, risk, environment, status, expires_at, "
          "decided_by, decided_at, consumed_at, expires_at <= now()")
DECIDE = ("UPDATE approval_requests SET status = %s, decided_by = %s, decided_at = now() "
          "WHERE id = %s AND status = 'PENDING' AND expires_at > now() AND requested_by <> %s "
          "RETURNING id, tenant_id, requested_by, action, action_hash, risk, environment, status, expires_at, "
          "decided_by, decided_at, consumed_at, expires_at <= now()")
SWEEP_LIST = ("SELECT id, tenant_id FROM approval_requests WHERE status = 'PENDING' AND expires_at <= now() "
              "ORDER BY expires_at LIMIT %s")
EXPIRE = "UPDATE approval_requests SET status = 'EXPIRED' WHERE id = %s AND status = 'PENDING' AND expires_at <= now()"
CANCEL = ("UPDATE approval_requests SET status = 'CANCELLED' WHERE id = %s AND status = 'PENDING' "
          "RETURNING id, tenant_id, requested_by, action, action_hash, risk, environment, status, expires_at, "
          "decided_by, decided_at, consumed_at, expires_at <= now()")
CONSUME = ("UPDATE approval_requests SET consumed_at = now() WHERE id = %s AND status = 'APPROVED' "
           "AND consumed_at IS NULL AND expires_at > now() AND action_hash = %s "
           "RETURNING id, tenant_id, requested_by, action, action_hash, risk, environment, status, expires_at, "
           "decided_by, decided_at, consumed_at, expires_at <= now()")


def _row(row) -> tuple[Approval, bool]:
    return Approval(*row[:12]), bool(row[12])


class ApprovalService:
    def __init__(self, sessions: SessionService, app_password: str | None = None,
                 audit_keys: audit.AuditKeys | None = None):
        self._sessions = sessions
        self._password = app_password or os.environ["NEXUS_APP_PASSWORD"]
        self._audit_keys = audit_keys

    # ---- plumbing --------------------------------------------------------------------------------------------
    @contextmanager
    def _tenant_tx(self, tenant_id: uuid.UUID):
        """nexus_app, one real transaction, tenant set for this transaction only (forced RLS does the rest)."""
        with connect("nexus_app", self._password) as c:
            c.autocommit = True
            with c.transaction():
                c.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant_id),))
                yield c

    def _audit(self, c, tenant_id, action, **kw) -> None:
        if self._audit_keys is None:
            self._audit_keys = audit.AuditKeys.from_env()
        audit.append(c, self._audit_keys, tenant_id, action, target_type="approval", **kw)

    def _session(self, raw: str) -> SessionInfo:
        info = self._sessions.validate(raw)
        if info is None:
            raise ApprovalError("SESSION_INVALID")
        return info

    def _authorize(self, raw: str, permission: str) -> SessionInfo:
        try:
            return self._sessions.authorize(raw, permission)
        except IdentityError as exc:
            raise ApprovalError(str(exc)) from None

    def expire_pending(self, claim_password: str | None = None, batch: int = 100) -> int:
        """Run by the scheduler (D-30). PENDING approvals past their expiry become EXPIRED and APPROVAL_EXPIRED is
        audited in the tenant's chain, with no actor (the system did it). The listing role sees four columns only;
        the change is made as nexus_app under the row's tenant, and the status guard sits in the SQL, so a request
        that was decided or expired meanwhile is skipped. Returns how many were expired."""
        with connect("nexus_job_claim", claim_password or os.environ["NEXUS_JOB_CLAIM_PASSWORD"]) as lister:
            lister.autocommit = True
            due = [(r[0], r[1]) for r in lister.execute(SWEEP_LIST, (int(batch),)).fetchall()]
        expired = 0
        for approval_id, tenant_id in due:
            with self._tenant_tx(tenant_id) as c:
                if c.execute(EXPIRE + " RETURNING id", (approval_id,)).fetchone():
                    self._audit(c, tenant_id, "APPROVAL_EXPIRED", target_id=approval_id, payload={"by": "SWEEPER"})
                    expired += 1
        return expired

    # ---- request ---------------------------------------------------------------------------------------------
    def request(self, raw: str, action: dict, expires_in_minutes: int = DEFAULT_EXPIRY_MINUTES, then=None) -> Approval:
        """A member with action.request asks for approval of one exact action. Returns the PENDING approval.

        `then(conn, approval)` runs inside the same transaction after the request is written and audited (the
        workflow run records its approval there): if it raises, the request is rolled back with it."""
        info = self._authorize(raw, "action.request")
        validate_action(action)
        if isinstance(expires_in_minutes, bool) or not isinstance(expires_in_minutes, int) \
                or not 1 <= expires_in_minutes <= MAX_EXPIRY_MINUTES:
            raise ApprovalError("EXPIRY_INVALID")
        approval_id = uuid.uuid4()  # chosen here so the hash can bind it
        with self._tenant_tx(info.tenant_id) as c:
            now = c.execute("SELECT now()").fetchone()[0]  # the transaction time, also used for created_at
            expires_at = now + timedelta(minutes=expires_in_minutes)
            digest_ = action_hash(info.tenant_id, approval_id, expires_at, action)
            row = c.execute(INSERT, (approval_id, info.tenant_id, info.user_id, audit.canonical(action).decode("ascii"), digest_,
                 action["risk"], action["environment"], expires_at)).fetchone()
            self._audit(c, info.tenant_id, "APPROVAL_REQUESTED", actor_id=info.user_id, target_id=approval_id,
                        payload={"risk": action["risk"], "environment": action["environment"],
                                 "expires_in_minutes": expires_in_minutes})
            if then is not None:
                then(c, _row(row)[0])
        return _row(row)[0]

    # ---- read ------------------------------------------------------------------------------------------------
    def get(self, raw: str, approval_id) -> Approval:
        """For the requester or anyone who may decide it. Another tenant's approval is NOT_FOUND (audited)."""
        info = self._session(raw)
        aid, error, found = _as_uuid(approval_id), None, None
        with self._tenant_tx(info.tenant_id) as c:
            row = c.execute(SELECT_PLAIN, (aid,)).fetchone() if aid else None
            if row is None:
                self._audit(c, info.tenant_id, "APPROVAL_NOT_FOUND", actor_id=info.user_id, target_id=aid,
                            payload={"op": "READ"})
                error = "NOT_FOUND"
            else:
                found = _row(row)[0]
        if error:
            raise ApprovalError(error)
        if found.requested_by != info.user_id:
            self._authorize(raw, DECIDE_PERMISSION[found.environment])
        return found

    # ---- decide ----------------------------------------------------------------------------------------------
    def _decision_error(self, raw: str, a: Approval, expired: bool, presented_hash: str) -> tuple[str | None, SessionInfo | None]:
        try:
            who = self._sessions.authorize(raw, DECIDE_PERMISSION[a.environment])  # APR-07; MFA-flagged permissions
        except IdentityError as exc:
            return str(exc), None
        if who.user_id == a.requested_by:
            return "SELF_APPROVAL", who  # APR-06
        if a.status != "PENDING":
            return "NOT_PENDING", who  # APR-03, APR-12
        if expired:
            return "EXPIRED", who  # APR-02
        if a.risk in FRESH_MFA_RISKS and not who.mfa_recent:
            return "MFA_REQUIRED", who  # MFA-06
        stored_ok = same_hash(action_hash(a.tenant_id, a.id, a.expires_at, a.action), a.action_hash)
        if not stored_ok or not same_hash(presented_hash, a.action_hash):
            return "HASH_MISMATCH", who  # APR-01
        return None, who

    def decide(self, raw: str, approval_id, approve: bool, presented_hash: str) -> Approval:
        """Approve or reject the exact action behind presented_hash. Exactly one decision can ever win."""
        if not isinstance(approve, bool):
            raise ApprovalError("ACTION_INVALID")
        info = self._session(raw)
        aid, error, result = _as_uuid(approval_id), None, None
        with self._tenant_tx(info.tenant_id) as c:
            row = c.execute(SELECT_LOCKED, (aid,)).fetchone() if aid else None
            if row is None:
                self._audit(c, info.tenant_id, "APPROVAL_NOT_FOUND", actor_id=info.user_id, target_id=aid,
                            payload={"op": "DECIDE"})
                error = "NOT_FOUND"  # APR-08: the same answer as a missing id
            else:
                a, expired = _row(row)
                error, who = self._decision_error(raw, a, expired, presented_hash)
                actor = who.user_id if who else info.user_id
                if error == "EXPIRED":
                    c.execute(EXPIRE, (a.id,))
                    self._audit(c, a.tenant_id, "APPROVAL_EXPIRED", actor_id=actor, target_id=a.id)
                elif error:
                    self._audit(c, a.tenant_id, "APPROVAL_DECISION_DENIED", actor_id=actor, target_id=a.id,
                                payload={"code": error})
                else:
                    status = "APPROVED" if approve else "REJECTED"
                    done = c.execute(DECIDE, (status, actor, a.id, actor)).fetchone()
                    if done is None:
                        error = "NOT_PENDING"
                        self._audit(c, a.tenant_id, "APPROVAL_DECISION_DENIED", actor_id=actor, target_id=a.id,
                                    payload={"code": error})
                    else:
                        result = _row(done)[0]
                        self._audit(c, a.tenant_id, "APPROVAL_" + status, actor_id=actor, target_id=a.id,
                                    payload={"risk": a.risk, "environment": a.environment})
        if error:
            raise ApprovalError(error)
        return result

    def cancel(self, raw: str, approval_id) -> Approval:
        """Only the requester, only while PENDING."""
        info = self._session(raw)
        aid, error, result = _as_uuid(approval_id), None, None
        with self._tenant_tx(info.tenant_id) as c:
            row = c.execute(SELECT_LOCKED, (aid,)).fetchone() if aid else None
            if row is None:
                self._audit(c, info.tenant_id, "APPROVAL_NOT_FOUND", actor_id=info.user_id, target_id=aid,
                            payload={"op": "CANCEL"})
                error = "NOT_FOUND"
            else:
                a, _ = _row(row)
                done = None
                if a.requested_by != info.user_id:
                    error = "FORBIDDEN"
                else:
                    done = c.execute(CANCEL, (a.id,)).fetchone()
                    error = None if done else "NOT_PENDING"
                if error:
                    self._audit(c, a.tenant_id, "APPROVAL_CANCEL_DENIED", actor_id=info.user_id, target_id=a.id,
                                payload={"code": error})
                else:
                    result = _row(done)[0]
                    self._audit(c, a.tenant_id, "APPROVAL_CANCELLED", actor_id=info.user_id, target_id=a.id)
        if error:
            raise ApprovalError(error)
        return result

    # ---- execution side (called by the worker, which has a tenant id from its job, not a session) -----------
    def _use(self, tenant_id: uuid.UUID, approval_id, action: dict | None, op: str, then=None) -> Approval:
        """op is CHECK (unused approval), CONSUME (use it once; `then(conn, approval)` runs in the same transaction)
        or DISPATCH (an approval already consumed for an execution; the stored action is presented)."""
        tid, aid = _as_uuid(tenant_id), _as_uuid(approval_id)
        if tid is None:
            raise ApprovalError("NOT_FOUND")
        consume = op == "CONSUME"
        error, result = None, None
        with self._tenant_tx(tid) as c:
            row = c.execute(SELECT_LOCKED if consume else SELECT_PLAIN, (aid,)).fetchone() if aid else None
            if row is None:
                self._audit(c, tid, "APPROVAL_NOT_FOUND", target_id=aid, payload={"op": op})
                error = "NOT_FOUND"
            else:
                a, expired = _row(row)
                try:
                    presented = action_hash(a.tenant_id, a.id, a.expires_at, a.action if op == "DISPATCH" else action)
                except ApprovalError:
                    presented = ""
                if a.status != "APPROVED":
                    error = "NOT_APPROVED"
                elif op == "DISPATCH" and a.consumed_at is None:
                    error = "NOT_CONSUMED"
                elif op != "DISPATCH" and a.consumed_at is not None:
                    error = "ALREADY_CONSUMED"  # APR-05
                elif expired:
                    error = "EXPIRED"
                elif not same_hash(presented, a.action_hash):
                    error = "HASH_MISMATCH"  # APR-11: changed arguments need a new approval
                elif consume:
                    done = c.execute(CONSUME, (a.id, presented)).fetchone()
                    if done is None:
                        error = "ALREADY_CONSUMED"
                    else:
                        result = _row(done)[0]
                        self._audit(c, tid, "APPROVAL_CONSUMED", target_id=a.id)
                        if then is not None:
                            then(c, result)  # an exception here rolls the consume back as well
                else:
                    result = a
                if error:
                    self._audit(c, tid, "APPROVAL_USE_DENIED", target_id=a.id, payload={"op": op, "code": error})
        if error:
            raise ApprovalError(error)
        return result

    def assert_executable(self, tenant_id: uuid.UUID, approval_id, action: dict) -> Approval:
        """Check without using: APPROVED, unused, unexpired, and this exact action. Refusals are audited."""
        return self._use(tenant_id, approval_id, action, "CHECK")

    def consume(self, tenant_id: uuid.UUID, approval_id, action: dict, then=None) -> Approval:
        """Mark the approval used for this exact action. Succeeds once; every later call is ALREADY_CONSUMED.

        `then(conn, approval)` runs inside the same transaction after the use is recorded (the execution outbox,
        decision D-27): if it raises, the use is rolled back with it."""
        return self._use(tenant_id, approval_id, action, "CONSUME", then)

    def assert_dispatchable(self, tenant_id: uuid.UUID, approval_id) -> Approval:
        """For the execution worker, after the consume: APPROVED, consumed, unexpired, and the stored action still
        hashes to the stored hash (a rewrite in the database is refused). Refusals are audited (op DISPATCH)."""
        return self._use(tenant_id, approval_id, None, "DISPATCH")
