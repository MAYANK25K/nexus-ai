"""An approval is a person's yes to one exact action. This file creates the request, takes the decision and later hands
the approval to the worker, once.

The trick is action_hash(): a fingerprint of the action together with the organisation, the approval id and the expiry
time. The approver answers for a fingerprint, and the worker may only run an action with that same fingerprint. Change
one letter after the yes and it no longer counts. The reasons are in decision D-24 in docs/SECURITY_DECISIONS.md.

A refusal is committed first and raised afterwards. Raising inside the transaction would also erase the audit event
that says somebody tried."""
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
FRESH_MFA_RISKS = frozenset({"HIGH", "CRITICAL"})  # these need a code from the last sessions.FRESH_MINUTES
DEFAULT_EXPIRY_MINUTES = 30
MAX_EXPIRY_MINUTES = 24 * 60
MAX_ACTION_BYTES = 16 * 1024
MAX_DEPTH = 8
# Put in front of everything we hash here, so this hash can never be mistaken for one made for another purpose.
HASH_DOMAIN = b"nexus-approval-v1|"

# Use these with fullmatch(). With match(), "$" also accepts a line break at the end of the text.
TOOL = re.compile(r"^[a-z][a-z0-9_.-]{0,79}$")
TOOL_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.+-]{0,39}$")
TARGET = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,199}$")
ARG_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
# jsonb cannot store these: the NUL character and half of a surrogate pair.
UNSTORABLE = re.compile(r"[\x00\ud800-\udfff]")
MAX_INT = 2**53 - 1  # a browser rounds bigger numbers, so the approver would see another number than the one we hash
REQUIRED_KEYS = frozenset({"tool", "args", "environment", "target_id", "risk"})
OPTIONAL_KEYS = frozenset({"tool_version"})


class ApprovalError(IdentityError):
    """The message is always one of these codes: NOT_FOUND, FORBIDDEN, MFA_REQUIRED, SESSION_INVALID, SELF_APPROVAL,
    NOT_PENDING, EXPIRED, HASH_MISMATCH, NOT_APPROVED, ALREADY_CONSUMED, NOT_CONSUMED, ACTION_INVALID or
    EXPIRY_INVALID."""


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


# The action and its hash
def _check_value(value, depth: int) -> None:
    if depth > MAX_DEPTH:
        raise ApprovalError("ACTION_INVALID")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if abs(value) > MAX_INT:
            raise ApprovalError("ACTION_INVALID")
        return
    if isinstance(value, str):
        if UNSTORABLE.search(value):
            raise ApprovalError("ACTION_INVALID")
        return
    if isinstance(value, list):
        for item in value:
            _check_value(item, depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not ARG_KEY.fullmatch(key):
                raise ApprovalError("ACTION_INVALID")
            _check_value(item, depth + 1)
        return
    # Floats land here on purpose: 1.0 can be written in several ways, and each way would give another hash.
    raise ApprovalError("ACTION_INVALID")


def validate_action(action) -> dict:
    """Return the action unchanged, or raise ACTION_INVALID. Nothing is repaired: what we check is what we hash."""
    if not isinstance(action, dict) or not REQUIRED_KEYS <= set(action) or set(action) - REQUIRED_KEYS - OPTIONAL_KEYS:
        raise ApprovalError("ACTION_INVALID")
    if not isinstance(action["tool"], str) or not TOOL.fullmatch(action["tool"]):
        raise ApprovalError("ACTION_INVALID")
    if "tool_version" in action and not (isinstance(action["tool_version"], str)
                                         and TOOL_VERSION.fullmatch(action["tool_version"])):
        raise ApprovalError("ACTION_INVALID")
    if action["environment"] not in tuple(DECIDE_PERMISSION) or action["risk"] not in RISKS:
        raise ApprovalError("ACTION_INVALID")
    if not isinstance(action["target_id"], str) or not TARGET.fullmatch(action["target_id"]):
        raise ApprovalError("ACTION_INVALID")
    if not isinstance(action["args"], dict):
        raise ApprovalError("ACTION_INVALID")
    _check_value(action["args"], 1)
    if len(audit.canonical(action)) > MAX_ACTION_BYTES:
        raise ApprovalError("ACTION_INVALID")
    return action


def action_hash(tenant_id: uuid.UUID, approval_id: uuid.UUID, expires_at: datetime, action: dict) -> str:
    """Two equal actions still get different hashes, because the approval id and the expiry are hashed as well. So a yes
    cannot be moved to another request or stretched in time."""
    bound = {"tenant_id": str(tenant_id), "approval_id": str(approval_id), "expires_at": audit._ts(expires_at),
             "action": validate_action(action)}
    return hashlib.sha256(HASH_DOMAIN + audit.canonical(bound)).hexdigest()


def same_hash(a: str, b: str) -> bool:
    return isinstance(a, str) and isinstance(b, str) and bool(SHA256_HEX.fullmatch(a)) and hmac.compare_digest(a, b)


def _as_uuid(value) -> uuid.UUID | None:
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError):
        return None


# All SQL is fixed text. The last column, "expires_at <= now()", asks the database whether the request is too old. We
# use the clock of the database everywhere, so a wrong clock on one of our servers changes nothing.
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


def _untouched(a: Approval) -> bool:
    """Is the stored request still what was asked for? Risk and environment are also kept in columns of their own, and
    those columns decide who may approve. So they must still agree with the hashed action."""
    try:
        digest = action_hash(a.tenant_id, a.id, a.expires_at, a.action)
    except ApprovalError:  # the stored action is not even well formed any more
        return False
    return same_hash(digest, a.action_hash) and (a.risk, a.environment) == (a.action["risk"], a.action["environment"])


class ApprovalService:
    def __init__(self, sessions: SessionService, app_password: str | None = None,
                 audit_keys: audit.AuditKeys | None = None):
        self._sessions = sessions
        self._password = app_password or os.environ["NEXUS_APP_PASSWORD"]
        self._audit_keys = audit_keys

    @contextmanager
    def _tenant_tx(self, tenant_id: uuid.UUID):
        """One transaction that can see one tenant. Row security in PostgreSQL hides every other row, so a query that
        forgets its tenant filter finds nothing instead of too much. The setting ends with the transaction."""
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
        """Close the requests nobody answered in time. The scheduler calls this. Returns how many were closed.

        Two database roles share the work: nexus_job_claim may look across tenants but sees only ids, status and expiry,
        and nexus_app makes the change inside one tenant. Somebody may settle a request between the two steps. The
        conditions inside EXPIRE then match nothing, and their decision stays."""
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

    def request(self, raw: str, action: dict, expires_in_minutes: int = DEFAULT_EXPIRY_MINUTES, then=None) -> Approval:
        """Ask for permission to run one exact action.

        The workflow passes `then` to link the request to its incident. It runs in the same transaction, so if it
        raises, the request disappears too."""
        info = self._authorize(raw, "action.request")
        validate_action(action)
        if isinstance(expires_in_minutes, bool) or not isinstance(expires_in_minutes, int) \
                or not 1 <= expires_in_minutes <= MAX_EXPIRY_MINUTES:
            raise ApprovalError("EXPIRY_INVALID")
        approval_id = uuid.uuid4()  # made here and not by the database, because the hash needs it
        with self._tenant_tx(info.tenant_id) as c:
            now = c.execute("SELECT now()").fetchone()[0]  # the same moment that created_at gets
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

    def get(self, raw: str, approval_id) -> Approval:
        """For the requester and for people who may decide it. An approval of another tenant looks like a missing
        one, so nobody can find out which ids are real."""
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

    def _decision_error(self, raw: str, a: Approval, expired: bool, presented_hash: str) -> tuple[str | None, SessionInfo | None]:
        """Why this person may not decide this request (None: they may), and who they are."""
        try:
            who = self._sessions.authorize(raw, DECIDE_PERMISSION[a.environment])
        except IdentityError as exc:
            return str(exc), None
        if who.user_id == a.requested_by:
            # We compare people, not roles: a requester who was made a manager in the meantime is still refused.
            return "SELF_APPROVAL", who
        if a.status != "PENDING":
            return "NOT_PENDING", who
        if expired:
            return "EXPIRED", who
        if a.risk in FRESH_MFA_RISKS and not who.mfa_recent:
            return "MFA_REQUIRED", who
        # Two questions: was the stored action changed since the request, and does the approver answer for this one?
        if not _untouched(a) or not same_hash(presented_hash, a.action_hash):
            return "HASH_MISMATCH", who
        return None, who

    def decide(self, raw: str, approval_id, approve: bool, presented_hash: str) -> Approval:
        """Approve or reject the action behind presented_hash, the fingerprint the person saw on the screen.

        The row stays locked until the end. When two managers click at the same moment, the second one waits and then
        finds that the request is no longer PENDING."""
        if not isinstance(approve, bool):
            raise ApprovalError("ACTION_INVALID")
        info = self._session(raw)
        aid, error, result = _as_uuid(approval_id), None, None
        with self._tenant_tx(info.tenant_id) as c:
            row = c.execute(SELECT_LOCKED, (aid,)).fetchone() if aid else None
            if row is None:
                self._audit(c, info.tenant_id, "APPROVAL_NOT_FOUND", actor_id=info.user_id, target_id=aid,
                            payload={"op": "DECIDE"})
                error = "NOT_FOUND"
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
        """Take a request back. Only the person who made it, and only while nobody has answered."""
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

    # From here on the caller is our own code, not a person. It has no session and brings the tenant id of its job.
    def _use(self, tenant_id: uuid.UUID, approval_id, action: dict | None, op: str, then=None) -> Approval:
        """The one gate in front of every use. `op` says what the caller wants. CHECK looks at an unused approval.
        CONSUME uses it up. DISPATCH looks at one that was used up for an execution, and checks the stored action."""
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
                    error = "ALREADY_CONSUMED"
                elif expired:
                    error = "EXPIRED"
                elif not _untouched(a) or not same_hash(presented, a.action_hash):
                    error = "HASH_MISMATCH"
                elif consume:
                    done = c.execute(CONSUME, (a.id, presented)).fetchone()
                    if done is None:
                        error = "ALREADY_CONSUMED"
                    else:
                        result = _row(done)[0]
                        self._audit(c, tid, "APPROVAL_CONSUMED", target_id=a.id)
                        if then is not None:
                            then(c, result)  # if this raises, the approval is unused again
                else:
                    result = a
                if error:
                    self._audit(c, tid, "APPROVAL_USE_DENIED", target_id=a.id, payload={"op": op, "code": error})
        if error:
            raise ApprovalError(error)
        return result

    def assert_executable(self, tenant_id: uuid.UUID, approval_id, action: dict) -> Approval:
        """Would consume() work right now? Changes nothing except the audit log, which keeps a refusal."""
        return self._use(tenant_id, approval_id, action, "CHECK")

    def consume(self, tenant_id: uuid.UUID, approval_id, action: dict, then=None) -> Approval:
        """Use the approval up for this exact action. Works once, after that it is ALREADY_CONSUMED.

        `then` runs in the same transaction. The execution is queued there, so "used" and "queued" happen together or
        not at all."""
        return self._use(tenant_id, approval_id, action, "CONSUME", then)

    def assert_dispatchable(self, tenant_id: uuid.UUID, approval_id) -> Approval:
        """The last look before an action really runs. Minutes may have passed in the queue, so the worker asks again
        whether the approval is still valid and the stored action still has its hash."""
        return self._use(tenant_id, approval_id, None, "DISPATCH")
