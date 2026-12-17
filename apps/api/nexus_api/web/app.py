"""Puts the web server together: sign-in and incident routes here, the other routes from their own files.

Every route needs exactly one policy(...), which says who may call it. A new route also has to be added to the list in
tests/test_api_db.py, and that test then tries it with every role. Something that belongs to another organisation
answers 404, exactly like something that does not exist.
"""
import os
import uuid

from fastapi import BackgroundTasks, Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from db.conn import connect
from nexus_api.approvals.service import ApprovalService
from nexus_api.audit.chain import AuditKeys
from nexus_api.execution.service import ExecutionService
from nexus_api.identity import permissions
from nexus_api.identity.mfa import MfaService
from nexus_api.identity.passwords import WeakPassword
from nexus_api.identity.ratelimit import RateLimiter
from nexus_api.identity.service import IdentityError
from nexus_api.knowledge.access import KnowledgeError
from nexus_api.knowledge.documents import KnowledgeService
from nexus_api.knowledge.retrieval import Embedder, HashEmbedder, default_embedder
from nexus_api.tools.gateway import ToolGateway
from nexus_api.tools.simulated_mcp import SimulatedMcpServer, default_registry
from nexus_api.web import knowledge as knowledge_routes
from nexus_api.web import portals, screens, spa
from nexus_api.web.security import (
    SESSION_COOKIE, RequestLog, SecurityMiddleware, WebSettings, clear_session_cookie, csrf_token, headers_for, is_page,
    set_session_cookie,
)
from nexus_api.workflow.service import RunView, WorkflowService

PUBLIC, AUTHENTICATED = "public", "authenticated"

# Error code -> HTTP status. A code that is missing here answers 400.
STATUS = {
    "SESSION_INVALID": 401, "INVALID_CREDENTIALS": 401,
    "FORBIDDEN": 403, "MFA_REQUIRED": 403, "REAUTH_REQUIRED": 403,
    "NOT_A_MEMBER": 404, "NOT_FOUND": 404,
    "MFA_ALREADY_ENROLLED": 409, "RESET_PENDING": 409, "RESET_CLOSED": 409,
    "SELF_APPROVAL": 403, "TOOL_NOT_ALLOWED": 403,
    "STATE_CONFLICT": 409, "NO_RECOMMENDATION": 409, "NOT_PENDING": 409, "EXPIRED": 409, "HASH_MISMATCH": 409,
    # a tool is used too often, or does not work at the moment
    "TOOL_RATE_LIMITED": 429, "TOOL_CIRCUIT_OPEN": 503, "TOOL_TIMEOUT": 504,
    "TOOL_FAILED": 502, "TOOL_OUTPUT_INVALID": 502,
    # the run reached its limit and was stopped on purpose, so sending the same request again will not help
    "BUDGET_ITERATIONS": 422, "BUDGET_TOOL_CALLS": 422, "BUDGET_TOKENS": 422,
    # the AI model gave no usable answer; nothing was proposed, and trying again is fine
    "MODEL_UNAVAILABLE": 503, "MODEL_OUTPUT_INVALID": 502, "ROUTE_NOT_ALLOWED": 502,
    # the search found a row that this person may not see, and stopped itself
    "LEAK_BLOCKED": 503,
}


class RateLimited(Exception):
    def __init__(self, retry_after: int):
        self.retry_after = retry_after


def policy(name: str):
    """Who may call a route: PUBLIC, AUTHENTICATED (any signed-in user) or the name of a permission."""
    def dependency(request: Request):
        if name == PUBLIC:
            return None
        raw = request.cookies.get(SESSION_COOKIE)
        if raw is None:
            raise IdentityError("SESSION_INVALID")
        svc = request.app.state.svc
        if name == AUTHENTICATED:
            info = svc.validate(raw)
            if info is None:
                raise IdentityError("SESSION_INVALID")
            return info
        return svc.authorize(raw, name)
    dependency.policy = name  # read by the test that compares all routes with the reviewed list
    return dependency


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginIn(Body):
    email: str = Field(max_length=254)
    password: str = Field(max_length=1024)  # more than a password may have, so that passwords.py gives the answer
    tenant_id: uuid.UUID | None = None


class CodeIn(Body):
    code: str = Field(max_length=64)


class PasswordChangeIn(Body):
    old_password: str = Field(max_length=1024)
    new_password: str = Field(max_length=1024)


class ResetRequestIn(Body):
    email: str = Field(max_length=254)


class ResetConfirmIn(Body):
    token: str = Field(max_length=200)
    new_password: str = Field(max_length=1024)


class PasswordIn(Body):
    password: str = Field(max_length=1024)


class RoleIn(Body):
    role: str = Field(max_length=40)


class IncidentIn(Body):
    title: str = Field(max_length=120)
    description: str = Field(default="", max_length=4000)


class InvestigateIn(Body):
    service: str = Field(max_length=40)
    environment: str = Field(max_length=20)


class DecisionIn(Body):
    approve: bool
    action_hash: str = Field(max_length=64)


def run_json(view: RunView, full: bool) -> dict:
    """What a run looks like to the outside. The person who reported it sees only the state. full=True adds the
    findings, and the exact action with its hash that an approver decides on."""
    out = {"incident_id": str(view.incident_id), "state": view.state, "incident_status": view.incident_status}
    if not full:
        return out
    action = view.action or {}
    out.update({
        "run_id": str(view.run_id), "route": view.route, "service": view.service, "environment": view.environment,
        "observed_state": view.observed_state, "recommendation": view.recommendation,
        "stop_code": view.stop_code,
        "citations": [str(c) for c in view.citations],
        "approval": None if view.approval_id is None else {
            "id": str(view.approval_id), "status": view.approval_status, "risk": view.risk,
            "action_hash": view.action_hash, "expires_at": view.expires_at.isoformat() if view.expires_at else None,
            "action": {"tool": action.get("tool"), "args": action.get("args"), "environment": action.get("environment"),
                       "target_id": action.get("target_id"), "risk": action.get("risk")}},
        "execution": None if view.execution_id is None else {"id": str(view.execution_id),
                                                             "status": view.execution_status},
    })
    return out


def default_workflow(svc: MfaService, server: SimulatedMcpServer) -> WorkflowService:
    """Only the services at the far end are simulated. Gateway, approvals and execution are the real ones."""
    approvals = ApprovalService(svc)
    return WorkflowService(svc, ToolGateway(default_registry(server)), approvals, ExecutionService(approvals))


def _drop_mail(email: str, token: str) -> None:
    """There is no mail system yet, so the reset link is thrown away. Do not log it: it would open the account."""


def create_app(settings: WebSettings | None = None, svc: MfaService | None = None,
               limiter: RateLimiter | None = None, mailer=_drop_mail, workflow: WorkflowService | None = None,
               mcp_server: SimulatedMcpServer | None = None, embedder: Embedder | None = None) -> FastAPI:
    settings = settings or WebSettings.from_env()
    local = settings.environment == "local"
    app = FastAPI(title="NEXUS AI", docs_url="/docs" if local else None, redoc_url=None,
                  openapi_url="/openapi.json" if local else None)
    app.state.settings, app.state.mailer = settings, mailer
    app.state.audit_keys = None  # read from the settings on first use
    app.state.svc = svc or MfaService()
    app.state.limiter = limiter or RateLimiter()
    # The simulated services live in the memory of this process. A worker that should restart them has to use this
    # very object, otherwise it restarts its own copy and the website never sees the service recover.
    app.state.mcp_server = mcp_server or SimulatedMcpServer()
    app.state.workflow = workflow or default_workflow(app.state.svc, app.state.mcp_server)
    app.state.embedder = embedder or default_embedder()  # saving and searching must use the same one to match
    app.add_middleware(SecurityMiddleware, settings=settings)
    app.add_middleware(RequestLog)  # the last one added runs first, so it also logs what the one above refuses

    @app.exception_handler(IdentityError)
    async def identity_error(request, exc):
        code = str(exc)
        if is_page(request.url.path):  # people on the plain pages get a page, not JSON
            return screens.error_page(code, STATUS.get(code, 400))
        return JSONResponse({"code": code}, status_code=STATUS.get(code, 400))

    @app.exception_handler(RequestValidationError)
    async def bad_input(request, exc):
        # FastAPI's own answer repeats what was sent, and on a sign-in with a typo that includes the password.
        return JSONResponse({"code": "INPUT_INVALID"}, status_code=422)

    @app.exception_handler(Exception)
    async def crash(request, exc):
        # Runs outside SecurityMiddleware, so the headers have to be added here. The log says what went wrong.
        return JSONResponse({"code": "INTERNAL_ERROR"}, status_code=500, headers=headers_for(request.url.path, 500))

    @app.exception_handler(WeakPassword)
    async def weak_password(request, exc):
        return JSONResponse({"code": str(exc)}, status_code=400)

    @app.exception_handler(RateLimited)
    async def rate_limited(request, exc):
        if is_page(request.url.path):
            response = screens.error_page("RATE_LIMITED", 429)
            response.headers["Retry-After"] = str(exc.retry_after)
            return response
        return JSONResponse({"code": "RATE_LIMITED"}, status_code=429, headers={"Retry-After": str(exc.retry_after)})

    def ip_of(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def check(*keys) -> None:
        wait = max(app.state.limiter.retry_after(kind, value) for kind, value in keys)
        if wait:
            raise RateLimited(wait)

    def with_session(raw: str, payload: dict, status: int = 200) -> JSONResponse:
        response = JSONResponse({**payload, "csrf_token": csrf_token(settings, raw)}, status_code=status)
        set_session_cookie(response, raw)
        return response

    def limited_secret(request: Request, info, action, secret: str = "code"):
        """Run a check of a code or password, and count it if it was wrong.

        Codes and passwords are counted apart. With one shared count, a thief who knows the password could type it
        after every fourth wrong phone code, set the count back to zero, and go on guessing codes forever."""
        key = ("USER_SECRET", f"{secret}:{info.user_id}")
        check(key)
        try:
            result = action(request.cookies[SESSION_COOKIE])
        except IdentityError as exc:
            if str(exc) in ("MFA_INVALID", "INVALID_CREDENTIALS"):
                app.state.limiter.fail(*key)
            raise
        app.state.limiter.clear(*key)
        return result

    # Open to everybody
    @app.get("/health")
    def health(_=Depends(policy(PUBLIC))):
        return {"ok": True}

    def sign_in(request: Request, email: str, password: str, tenant_id: uuid.UUID | None) -> dict:
        """Used by /auth/login and by the plain sign-in page. Returns {"tenants": [...]} if the person belongs to
        several and has to choose, else the new session as {"raw", "tenant", "role", "user_id"}."""
        ip, account = ip_of(request), email.strip().lower()
        check(("LOGIN_IP", ip), ("LOGIN_ACCOUNT", account))
        svc, limiter = app.state.svc, app.state.limiter
        result = svc.authenticate(email, password)
        tenants = [t for t, _ in result.memberships]
        if not result.ok or not tenants:
            limiter.fail("LOGIN_IP", ip)
            limiter.fail("LOGIN_ACCOUNT", account)
            raise IdentityError("INVALID_CREDENTIALS")
        # The address is not cleared, or somebody with one account of their own could go on guessing other people's.
        limiter.clear("LOGIN_ACCOUNT", account)
        if tenant_id is None and len(tenants) > 1:
            return {"tenants": tenants}
        tenant = tenant_id or tenants[0]
        if tenant not in tenants:
            raise IdentityError("NOT_A_MEMBER")
        old = request.cookies.get(SESSION_COOKIE)
        if old:
            svc.revoke(old, "REPLACED_BY_LOGIN")
        return {"raw": svc.create_session(result.user_id, tenant), "tenant": tenant,
                "role": dict(result.memberships)[tenant], "user_id": result.user_id}

    @app.post("/auth/login")
    def login(body: LoginIn, request: Request, _=Depends(policy(PUBLIC))):
        out = sign_in(request, body.email, body.password, body.tenant_id)
        if "raw" not in out:
            return JSONResponse({"code": "TENANT_REQUIRED", "tenants": [str(t) for t in out["tenants"]]}, status_code=400)
        return with_session(out["raw"], {"tenant_id": str(out["tenant"]), "role": out["role"],
                                         "mfa_enrolled": app.state.svc.mfa_enrolled(out["user_id"])})

    @app.post("/auth/password/reset/request", status_code=202)
    def reset_request(body: ResetRequestIn, request: Request, background: BackgroundTasks, _=Depends(policy(PUBLIC))):
        key = ("RESET_IP", ip_of(request))
        check(key)
        app.state.limiter.fail(*key)  # counts even when nothing is wrong, because every request can send a mail
        # First the answer, then the work. A real account takes longer (a new link, a mail), and that delay would tell
        # a stranger which emails have an account.
        background.add_task(send_reset_link, body.email)
        return {"ok": True}

    def send_reset_link(email: str) -> None:
        token = app.state.svc.request_reset(email)
        if token:
            app.state.mailer(email.strip().lower(), token)

    @app.post("/auth/password/reset/confirm", status_code=204)
    def reset_confirm(body: ResetConfirmIn, request: Request, _=Depends(policy(PUBLIC))):
        key = ("RESET_IP", ip_of(request))
        check(key)
        if not app.state.svc.reset_password(body.token, body.new_password):
            app.state.limiter.fail(*key)
            raise IdentityError("TOKEN_INVALID")
        return Response(status_code=204)

    # Any signed-in user
    @app.get("/me")
    def me(request: Request, info=Depends(policy(AUTHENTICATED))):
        email, organisation = app.state.svc.profile(info)
        return {"user_id": str(info.user_id), "tenant_id": str(info.tenant_id), "role": info.role,
                "email": email, "organisation": organisation, "simulated": True,  # the website shows a notice for this
                "mfa_verified": info.mfa_verified_at is not None,
                "mfa_enrolled": app.state.svc.mfa_enrolled(info.user_id),
                "csrf_token": csrf_token(settings, request.cookies[SESSION_COOKIE])}

    @app.post("/auth/logout", status_code=204)
    def logout(request: Request, _=Depends(policy(AUTHENTICATED))):
        app.state.svc.revoke(request.cookies[SESSION_COOKIE])
        response = Response(status_code=204)
        clear_session_cookie(response)
        return response

    @app.post("/auth/mfa/verify")
    def mfa_verify(body: CodeIn, request: Request, info=Depends(policy(AUTHENTICATED))):
        raw = limited_secret(request, info, lambda s: app.state.svc.verify_totp(s, body.code))
        return with_session(raw, {"mfa_verified": True})

    @app.post("/auth/mfa/enroll/begin")
    def mfa_enroll_begin(request: Request, _=Depends(policy(AUTHENTICATED))):
        secret, uri = app.state.svc.begin_enrollment(request.cookies[SESSION_COOKIE])
        return {"secret": secret, "otpauth_uri": uri}

    @app.post("/auth/mfa/enroll/confirm")
    def mfa_enroll_confirm(body: CodeIn, request: Request, info=Depends(policy(AUTHENTICATED))):
        raw, codes = limited_secret(request, info, lambda s: app.state.svc.confirm_enrollment(s, body.code))
        return with_session(raw, {"recovery_codes": codes})

    @app.post("/auth/mfa/recovery")
    def mfa_recovery(body: CodeIn, request: Request, info=Depends(policy(AUTHENTICATED))):
        raw = limited_secret(request, info, lambda s: app.state.svc.use_recovery_code(s, body.code))
        return with_session(raw, {"mfa_verified": False})

    @app.post("/auth/password/change")
    def password_change(body: PasswordChangeIn, request: Request, info=Depends(policy(AUTHENTICATED))):
        raw = limited_secret(request, info, secret="password",
                             action=lambda s: app.state.svc.change_password(s, body.old_password, body.new_password))
        return with_session(raw, {"ok": True})

    @app.post("/auth/reauth", status_code=204)
    def reauth(body: PasswordIn, request: Request, info=Depends(policy(AUTHENTICATED))):
        limited_secret(request, info, secret="password",
                       action=lambda s: app.state.svc.reauthenticate(s, body.password))
        return Response(status_code=204)

    @app.post("/auth/mfa-reset/{reset_id}/cancel", status_code=204)
    def mfa_reset_cancel(reset_id: uuid.UUID, request: Request, _=Depends(policy(AUTHENTICATED))):
        app.state.svc.cancel_mfa_reset(request.cookies[SESSION_COOKIE], reset_id)
        return Response(status_code=204)

    # Needs a permission
    @app.post("/admin/users/{user_id}/mfa-reset", status_code=202)
    def mfa_reset_request(user_id: uuid.UUID, request: Request, _=Depends(policy("user.manage"))):
        reset_id = app.state.svc.request_mfa_reset(request.cookies[SESSION_COOKIE], user_id)
        return {"reset_id": str(reset_id)}

    @app.put("/admin/users/{user_id}/role", status_code=204)
    def set_role(user_id: uuid.UUID, body: RoleIn, request: Request, _=Depends(policy("role.manage"))):
        app.state.svc.set_role(request.cookies[SESSION_COOKIE], user_id, body.role)
        return Response(status_code=204)

    @app.get("/documents/{doc_id}")
    def get_document(doc_id: uuid.UUID, info=Depends(policy("knowledge.read"))):
        # download() looks up role and department again, so somebody who just left the department gets nothing.
        if app.state.audit_keys is None:
            app.state.audit_keys = AuditKeys.from_env()
        with connect("nexus_app", os.environ["NEXUS_APP_PASSWORD"]) as c:
            c.autocommit = True
            try:
                doc = KnowledgeService(c, app.state.audit_keys, embedder=HashEmbedder()).download(
                    info.tenant_id, info.user_id, doc_id)
            except KnowledgeError as exc:
                raise IdentityError("FORBIDDEN" if exc.code in ("FORBIDDEN", "NOT_A_MEMBER") else "NOT_FOUND") from None
        return {"id": str(doc.document_id), "title": doc.title, "department_id": str(doc.department_id),
                "version": doc.version, "sha256": doc.sha256, "content": doc.content, "trust": doc.trust}

    # Incidents, from the report to the decision
    def full_view(info) -> bool:
        return "incident.read" in permissions.ROLE_PERMISSIONS.get(info.role, ())

    @app.post("/incidents", status_code=201)
    def report_incident(body: IncidentIn, request: Request, info=Depends(policy("incident.report"))):
        view = app.state.workflow.report(request.cookies[SESSION_COOKIE], body.title, body.description)
        return run_json(view, full_view(info))

    @app.get("/incidents/{incident_id}")
    def incident_status(incident_id: uuid.UUID, request: Request, info=Depends(policy("incident.read_own"))):
        view = app.state.workflow.status(request.cookies[SESSION_COOKIE], incident_id)
        return run_json(view, full_view(info))

    @app.post("/incidents/{incident_id}/investigate")
    def investigate_incident(incident_id: uuid.UUID, body: InvestigateIn, request: Request,
                             _=Depends(policy("incident.investigate"))):
        view = app.state.workflow.investigate(request.cookies[SESSION_COOKIE], incident_id, body.service,
                                              body.environment)
        return run_json(view, True)

    @app.post("/incidents/{incident_id}/request-action")
    def request_incident_action(incident_id: uuid.UUID, request: Request, _=Depends(policy("action.request"))):
        view = app.state.workflow.request_action(request.cookies[SESSION_COOKIE], incident_id)
        return run_json(view, True)

    @app.post("/incidents/{incident_id}/decision")
    def decide_incident_action(incident_id: uuid.UUID, body: DecisionIn, request: Request,
                               _=Depends(policy("incident.read"))):
        # Reading incidents is enough to get in here. The approvals service does the real check, because the needed
        # permission depends on where the action would run.
        view = app.state.workflow.decide(request.cookies[SESSION_COOKIE], incident_id, body.approve, body.action_hash)
        return run_json(view, True)

    portals.register(app, policy, run_json=run_json, full_view=full_view)  # what the website reads
    knowledge_routes.register(app, policy)  # departments, documents, search
    screens.register(app, policy, sign_in=sign_in, limited_secret=limited_secret,  # plain pages without JavaScript
                     status_of=lambda code: STATUS.get(code, 400))
    spa.register(app, policy, PUBLIC)  # the files of the website itself
    return app
