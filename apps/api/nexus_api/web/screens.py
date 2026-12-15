"""Plain, accessible HTML screens over the existing services (Phase 6 MVP, WEB-02; decision D-34).

Sign in, MFA verify and first enrollment, report an incident and follow it (Employee), the incident list, investigate
and request the restart (IT Operator), pending decisions with the action shown plainly and a fresh TOTP code for every
decision (Manager), sign out. Visual design is deferred (D-20).

Rules that keep the pages safe:
- Every route declares exactly one policy(...) (AUTHZ-01, tests/test_api_db.py). The services behind them recheck the
  permission, the tenant and the department on every request, exactly as for the JSON API.
- Every value that is not a constant goes through `render`, which HTML-escapes it (quotes included) unless it is
  already `Html` built by `render` itself. Nothing typed by a person, read from a document or returned by a tool is
  ever marked `Html` by hand. Incident text, citation snippets, error codes and tool results are shown as text.
- No script at all, one first-party stylesheet: the page CSP (security.PAGE_CSP) has no 'unsafe-inline' and no
  script source. Forms POST to this origin with the CSRF token in a hidden field; the middleware checks it and the
  Origin header (WEB-01).
- Accessibility basics: lang, one h1 per page and headings in order, a label for every input, errors tied to their
  field with aria-describedby and aria-invalid, a skip link, a visible focus outline, buttons and links only (works
  with the keyboard alone).
"""
import html
import os
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from string import Template

from fastapi import Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from db.conn import connect
from nexus_api.audit import chain
from nexus_api.audit.chain import AuditKeys
from nexus_api.identity import permissions
from nexus_api.identity.service import IdentityError
from nexus_api.web.security import (
    CSRF_FIELD, SESSION_COOKIE, clear_session_cookie, csrf_token, form_value, set_session_cookie,
)

PUBLIC, AUTHENTICATED = "public", "authenticated"
SNIPPET_CHARS = 240
ENVIRONMENTS = ("NONPROD", "PRODUCTION")

# Fixed statements only. Read as nexus_app under forced row security with the tenant (and the user, for the
# department predicate on chunks) set in the transaction.
LIST_ALL = ("SELECT i.id, i.title, i.status, r.state, i.created_at FROM incidents i "
            "JOIN workflow_runs r ON r.tenant_id = i.tenant_id AND r.incident_id = i.id "
            "ORDER BY i.created_at DESC, i.id LIMIT 50")
LIST_OWN = ("SELECT i.id, i.title, i.status, r.state, i.created_at FROM incidents i "
            "JOIN workflow_runs r ON r.tenant_id = i.tenant_id AND r.incident_id = i.id "
            "WHERE i.reporter_id = %s ORDER BY i.created_at DESC, i.id LIMIT 50")
INCIDENT_TEXT = "SELECT title, description, created_at FROM incidents WHERE id = %s"
AWAITING = ("SELECT incident_id FROM workflow_runs WHERE state = 'AWAITING_APPROVAL' "
            "ORDER BY updated_at, id LIMIT 20")
CITED = ("SELECT c.id, d.title, c.text FROM chunks c "
         "JOIN document_versions v ON v.tenant_id = c.tenant_id AND v.id = c.document_version_id "
         "JOIN documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id "
         "WHERE c.id = ANY(%s)")

MESSAGES = {
    "INVALID_CREDENTIALS": "The email address or the password is not right.",
    "TENANT_REQUIRED": "Your account belongs to more than one organisation. Choose one.",
    "NOT_A_MEMBER": "You are not a member of that organisation.",
    "MFA_INVALID": "That code is not right, or it was already used. Wait for the next code and try again.",
    "MFA_ALREADY_ENROLLED": "An authenticator is already set up for this account.",
    "MFA_REQUIRED": "Enter a code from your authenticator first.",
    "SESSION_INVALID": "Please sign in.",
    "FORBIDDEN": "Your role may not do this.",
    "NOT_FOUND": "Not found.",
    "INPUT_INVALID": "Check the title (1 to 120 characters on one line) and the description (up to 4000 characters).",
    "STATE_CONFLICT": "This incident has already moved on. Reload the page.",
    "NO_RECOMMENDATION": "There is no restart recommendation to request.",
    "TOOL_ARGS_INVALID": "The service name or the environment is not valid.",
    "TOOL_NOT_ALLOWED": "That tool is not allowed here.",
    "HASH_MISMATCH": "The action changed after this page was shown. Reload and check it again.",
    "SELF_APPROVAL": "You requested this action, so another person must decide it.",
    "EXPIRED": "The approval request expired.",
    "NOT_PENDING": "This request was already decided.",
    "RATE_LIMITED": "Too many attempts. Wait a few minutes and try again.",
    "REAUTH_REQUIRED": "Sign in again to do this.",
}


# ---- safe HTML ------------------------------------------------------------------------------------------------
class Html(str):
    """Markup that is already safe. Only `render`, `join` and constants in this module make it."""


def esc(value) -> str:
    return html.escape(str(value), quote=True)


def render(template: str, **values) -> Html:
    """Fill a constant $-template. Every value is HTML-escaped unless it is Html already."""
    return Html(Template(template).substitute({k: v if isinstance(v, Html) else esc(v) for k, v in values.items()}))


def join(parts) -> Html:
    return Html("".join(p if isinstance(p, Html) else esc(p) for p in parts))


NOTHING = Html("")


def message(code: str) -> str:
    return MESSAGES.get(code, "The request was refused.")


def field(label: str, name: str, *, prefix: str = "f", kind: str = "text", value: str = "", error: str | None = None,
          hint: str | None = None, attrs: Html = NOTHING) -> Html:
    """One labelled input; its hint and its error are tied to it (aria-describedby, aria-invalid)."""
    fid = f"{prefix}-{name}"
    described = [f"{fid}-hint"] if hint else []
    if error:
        described.append(f"{fid}-error")
    hint_html = render('<p id="${id}-hint" class="hint">$hint</p>', id=fid, hint=hint) if hint else NOTHING
    error_html = render('<p id="${id}-error" class="error">Error: $msg ($code)</p>', id=fid, msg=message(error),
                        code=error) if error else NOTHING
    aria = render(' aria-describedby="$ids"', ids=" ".join(described)) if described else NOTHING
    invalid = Html(' aria-invalid="true"') if error else NOTHING
    if kind == "textarea":
        control = render('<textarea id="$id" name="$name" rows="6"$aria$invalid$attrs>$value</textarea>', id=fid,
                         name=name, aria=aria, invalid=invalid, attrs=attrs, value=value)
    else:
        control = render('<input id="$id" name="$name" type="$kind" value="$value"$aria$invalid$attrs>', id=fid,
                         name=name, kind=kind, value=value, aria=aria, invalid=invalid, attrs=attrs)
    return render('<div class="field"><label for="$id">$label</label>$hint$control$error</div>', id=fid, label=label,
                  hint=hint_html, control=control, error=error_html)


def select(label: str, name: str, options, *, prefix: str = "f", value: str = "", error: str | None = None) -> Html:
    fid = f"{prefix}-{name}"
    opts = join(render('<option value="$v"$sel>$v</option>', v=o, sel=Html(" selected") if o == value else NOTHING)
                for o in options)
    error_html = render('<p id="${id}-error" class="error">Error: $msg ($code)</p>', id=fid, msg=message(error),
                        code=error) if error else NOTHING
    aria = render(' aria-describedby="${id}-error" aria-invalid="true"', id=fid) if error else NOTHING
    return render('<div class="field"><label for="$id">$label</label><select id="$id" name="$name"$aria>$opts'
                  '</select>$error</div>', id=fid, label=label, name=name, aria=aria, opts=opts, error=error_html)


def hidden_csrf(raw: str | None, settings) -> Html:
    if not raw:
        return NOTHING
    return render('<input type="hidden" name="$n" value="$v">', n=CSRF_FIELD, v=csrf_token(settings, raw))


def alert(code: str | None) -> Html:
    if not code:
        return NOTHING
    return render('<div class="alert" role="alert"><p>$msg</p><p>Code: <span class="code">$code</span></p></div>',
                  msg=message(code), code=code)


PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>$title - NEXUS AI</title>
<link rel="stylesheet" href="/ui/static/app.css">
</head>
<body>
<a class="skip" href="#main">Skip to the main content</a>
<header><p class="brand">NEXUS AI</p>$nav</header>
<main id="main">
<h1>$title</h1>
$body
</main>
</body>
</html>
"""

STYLESHEET = """html { font-family: system-ui, sans-serif; line-height: 1.5; color: #1b1b1b; background: #fff; }
body { margin: 0 auto; max-width: 52rem; padding: 0 1rem 3rem; }
.skip { position: absolute; left: -999px; }
.skip:focus { position: static; display: inline-block; padding: .5rem; background: #ffd; }
header { display: flex; flex-wrap: wrap; gap: 1rem; align-items: center; border-bottom: 1px solid #888; }
.brand { font-weight: bold; margin-right: auto; }
nav ul { list-style: none; display: flex; flex-wrap: wrap; gap: 1rem; padding: 0; margin: 0; align-items: center; }
a { color: #0b4fae; }
a:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible {
  outline: 3px solid #b35900; outline-offset: 2px; }
.field { margin: 1rem 0; }
label { display: block; font-weight: bold; }
input, select, textarea { font: inherit; padding: .4rem; border: 1px solid #555; max-width: 100%; }
textarea { width: 100%; }
button { font: inherit; padding: .4rem 1rem; border: 2px solid #0b4fae; background: #0b4fae; color: #fff; cursor: pointer; }
button.secondary { background: #fff; color: #0b4fae; }
form.inline { display: inline; }
.hint { color: #444; margin: .2rem 0; }
.error, .alert { color: #a30000; }
.alert { border: 2px solid #a30000; padding: .5rem 1rem; }
[aria-invalid="true"] { border: 2px solid #a30000; }
.text { white-space: pre-wrap; border-left: 4px solid #888; padding-left: .75rem; }
.code, code { font-family: ui-monospace, monospace; overflow-wrap: anywhere; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; border-bottom: 1px solid #ccc; padding: .4rem; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: .2rem 1rem; }
dt { font-weight: bold; }
dd { margin: 0; }
section.decision { border: 1px solid #888; padding: 0 1rem 1rem; margin: 1rem 0; }
"""


def register(app, policy, *, sign_in, limited_secret, status_of):
    """Add the page routes. `sign_in` and `limited_secret` are the API's own helpers (same rate limits, AUTH-04)."""
    settings = app.state.settings

    def can(info, perm: str) -> bool:
        return info is not None and perm in permissions.ROLE_PERMISSIONS.get(info.role, ())

    def nav(info, raw) -> Html:
        if info is None:
            return render('<nav aria-label="Main"><ul><li><a href="/ui/login">Sign in</a></li></ul></nav>')
        links = [render('<li><a href="/ui/">Home</a></li>')]
        if can(info, "incident.report"):
            links.append(render('<li><a href="/ui/incidents/new">Report an incident</a></li>'))
        if can(info, "incident.read_own"):
            links.append(render('<li><a href="/ui/incidents">Incidents</a></li>'))
        if can(info, "incident.read"):
            links.append(render('<li><a href="/ui/approvals">Pending decisions</a></li>'))
        links.append(render('<li><form class="inline" method="post" action="/ui/logout">$csrf'
                            '<button type="submit" class="secondary">Sign out</button></form></li>',
                            csrf=hidden_csrf(raw, settings)))
        return render('<nav aria-label="Main"><ul>$links</ul></nav>', links=join(links))

    def page(title: str, body: Html, info=None, raw=None, status: int = 200) -> HTMLResponse:
        return HTMLResponse(render(PAGE, title=title, nav=nav(info, raw), body=body), status_code=status)

    def redirect(url: str, raw: str | None = None) -> RedirectResponse:
        response = RedirectResponse(url, status_code=303)
        if raw:
            set_session_cookie(response, raw)
        return response

    def with_cookie(response, raw: str):
        set_session_cookie(response, raw)
        return response

    async def form(request: Request) -> dict:
        """The urlencoded form as {name: first value}. The middleware already bounded its size."""
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/x-www-form-urlencoded":
            return {}
        body = await request.body()
        names = ("email", "password", "tenant_id", "code", "title", "description", "service", "environment",
                 "action_hash", "decision")
        return {n: form_value(body, n) for n in names}

    def raw_of(request: Request) -> str:
        return request.cookies[SESSION_COOKIE]

    def keys() -> AuditKeys:
        if app.state.audit_keys is None:
            app.state.audit_keys = AuditKeys.from_env()
        return app.state.audit_keys

    @contextmanager
    def tenant_tx(info):
        with connect("nexus_app", os.environ["NEXUS_APP_PASSWORD"]) as c:
            c.autocommit = True
            with c.transaction():
                c.execute("SELECT set_config('app.tenant_id', %s, true), set_config('app.user_id', %s, true)",
                          (str(info.tenant_id), str(info.user_id)))
                yield c

    # ---- stylesheet and errors ---------------------------------------------------------------------------------
    @app.get("/ui/static/app.css")
    def stylesheet(_=Depends(policy(PUBLIC))):
        return Response(STYLESHEET, media_type="text/css")

    # ---- sign in, MFA, sign out --------------------------------------------------------------------------------
    def login_page(error=None, email="", tenants=(), status=200):
        tenant_html = NOTHING
        if tenants:
            tenant_html = select("Organisation", "tenant_id", [str(t) for t in tenants], prefix="login")
        body = render(
            '$alert<form method="post" action="/ui/login" novalidate>'
            '$email$password$tenant<button type="submit">Sign in</button></form>',
            alert=alert(error),
            email=field("Email address", "email", prefix="login", kind="email", value=email,
                        error=error if error in ("INVALID_CREDENTIALS",) else None,
                        attrs=Html(' autocomplete="username" required')),
            password=field("Password", "password", prefix="login", kind="password",
                           error=error if error in ("INVALID_CREDENTIALS",) else None,
                           attrs=Html(' autocomplete="current-password" required')),
            tenant=tenant_html)
        return page("Sign in", body, status=status)

    @app.get("/ui/login")
    def login_form(_=Depends(policy(PUBLIC))):
        return login_page()

    @app.post("/ui/login")
    def login_submit(request: Request, f: dict = Depends(form), _=Depends(policy(PUBLIC))):
        email, password = f.get("email", "")[:254], f.get("password", "")[:1024]
        tenant = None
        if f.get("tenant_id"):
            try:
                tenant = uuid.UUID(f["tenant_id"])
            except ValueError:
                return login_page("NOT_A_MEMBER", email, status=404)
        try:
            out = sign_in(request, email, password, tenant)
        except IdentityError as exc:
            return login_page(str(exc), email, status=status_of(str(exc)))
        if "raw" not in out:
            return login_page("TENANT_REQUIRED", email, out["tenants"], status=400)
        return redirect("/ui/mfa", out["raw"])

    @app.post("/ui/logout")
    def logout_submit(request: Request, _=Depends(policy(AUTHENTICATED))):
        app.state.svc.revoke(raw_of(request))
        response = redirect("/ui/login")
        clear_session_cookie(response)
        return response

    def mfa_page(info, raw, error=None, status=200):
        if app.state.svc.mfa_enrolled(info.user_id):
            body = render(
                '<p>Enter the 6-digit code from your authenticator app.</p>$alert'
                '<form method="post" action="/ui/mfa">$csrf$code<button type="submit">Verify</button></form>',
                alert=alert(error), csrf=hidden_csrf(raw, settings),
                code=field("Code", "code", prefix="mfa", error=error,
                           attrs=Html(' inputmode="numeric" autocomplete="one-time-code" maxlength="6" required')))
            return page("Verify your sign-in", body, info, raw, status)
        body = render(
            '<p>Your account has no authenticator yet. Every account must set one up before it can be used.</p>$alert'
            '<form method="post" action="/ui/mfa/enroll">$csrf<button type="submit">Set up an authenticator</button>'
            '</form>', alert=alert(error), csrf=hidden_csrf(raw, settings))
        return page("Set up your authenticator", body, info, raw, status)

    @app.get("/ui/mfa")
    def mfa_form(request: Request, info=Depends(policy(AUTHENTICATED))):
        return mfa_page(info, raw_of(request))

    @app.post("/ui/mfa")
    def mfa_submit(request: Request, f: dict = Depends(form), info=Depends(policy(AUTHENTICATED))):
        code = f.get("code", "")[:64]
        try:
            raw = limited_secret(request, info, lambda s: app.state.svc.verify_totp(s, code))
        except IdentityError as exc:
            return mfa_page(info, raw_of(request), str(exc), status_of(str(exc)))
        return redirect("/ui/", raw)

    def confirm_form(raw, error=None) -> Html:
        return render('<form method="post" action="/ui/mfa/enroll/confirm">$csrf$code'
                      '<button type="submit">Confirm</button></form>', csrf=hidden_csrf(raw, settings),
                      code=field("Code from the app", "code", prefix="enroll", error=error,
                                 attrs=Html(' inputmode="numeric" autocomplete="one-time-code" maxlength="6" '
                                            'required')))

    @app.post("/ui/mfa/enroll")
    def enroll_begin(request: Request, info=Depends(policy(AUTHENTICATED))):
        raw = raw_of(request)
        try:
            secret, uri = app.state.svc.begin_enrollment(raw)
        except IdentityError as exc:
            return mfa_page(info, raw, str(exc), status_of(str(exc)))
        grouped = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
        body = render(
            '<p>Add this account to your authenticator app by typing the key below (choose "time-based"). '
            'It is shown only now.</p>'
            '<h2>Setup key</h2><p class="code" id="secret">$grouped</p>'
            '<details><summary>Setup link (otpauth)</summary><p><code>$uri</code></p></details>'
            '<h2>Confirm</h2><p>Then enter the code the app shows.</p>$form',
            grouped=grouped, uri=uri, form=confirm_form(raw))
        return page("Set up your authenticator", body, info, raw)

    @app.post("/ui/mfa/enroll/confirm")
    def enroll_confirm(request: Request, f: dict = Depends(form), info=Depends(policy(AUTHENTICATED))):
        code = f.get("code", "")[:64]
        try:
            raw, codes = limited_secret(request, info, lambda s: app.state.svc.confirm_enrollment(s, code))
        except IdentityError as exc:
            old = raw_of(request)
            body = render('$alert$form<p>Lost the key? <form class="inline" method="post" action="/ui/mfa/enroll">'
                          '$csrf<button type="submit" class="secondary">Start again</button></form></p>',
                          alert=alert(str(exc)), form=confirm_form(old, str(exc)), csrf=hidden_csrf(old, settings))
            return page("Set up your authenticator", body, info, old, status_of(str(exc)))
        items = join(render("<li><code>$c</code></li>", c=c) for c in codes)
        body = render('<p>Your authenticator is set up. Keep these recovery codes somewhere safe. Each works once, '
                      'and they are shown only now.</p><h2>Recovery codes</h2><ul>$items</ul>'
                      '<p><a href="/ui/">Continue</a></p>', items=items)
        return with_cookie(page("Authenticator set up", body, app.state.svc.validate(raw), raw), raw)

    # ---- home ----------------------------------------------------------------------------------------------------
    @app.get("/ui/")
    def home(request: Request, info=Depends(policy(AUTHENTICATED))):
        raw = raw_of(request)
        enrolled = app.state.svc.mfa_enrolled(info.user_id)
        if info.mfa_verified_at is None:
            todo = render('<p><a href="/ui/mfa">$t</a></p>',
                          t="Verify your sign-in code" if enrolled else "Set up your authenticator")
        else:
            todo = render("<p>Your sign-in code is verified.</p>")
        tasks = []
        if can(info, "incident.report"):
            tasks.append(render('<li><a href="/ui/incidents/new">Report an incident</a></li>'))
        if can(info, "incident.read_own"):
            tasks.append(render('<li><a href="/ui/incidents">$t</a></li>',
                                t="All incidents" if can(info, "incident.read") else "My incidents"))
        if can(info, "incident.read"):
            tasks.append(render('<li><a href="/ui/approvals">Pending decisions</a></li>'))
        body = render('<p>Signed in as role <strong>$role</strong>.</p>$todo<h2>What you can do</h2><ul>$tasks</ul>',
                      role=info.role, todo=todo, tasks=join(tasks))
        return page("Home", body, info, raw)

    # ---- incidents -----------------------------------------------------------------------------------------------
    def report_page(info, raw, error=None, title="", description="", status=200):
        body = render(
            '<p>Describe what is wrong. An IT Operator will look at it.</p>$alert'
            '<form method="post" action="/ui/incidents">$csrf$title$description'
            '<button type="submit">Report</button></form>',
            alert=alert(error), csrf=hidden_csrf(raw, settings),
            title=field("Title", "title", prefix="report", value=title, error=error, hint="One line, up to 120 characters.",
                        attrs=Html(' maxlength="120" required')),
            description=field("Description", "description", prefix="report", kind="textarea", value=description,
                              error=error, hint="Up to 4000 characters.", attrs=Html(' maxlength="4000"')))
        return page("Report an incident", body, info, raw, status)

    @app.get("/ui/incidents/new")
    def report_form(request: Request, info=Depends(policy("incident.report"))):
        return report_page(info, raw_of(request))

    @app.post("/ui/incidents")
    def report_submit(request: Request, f: dict = Depends(form), info=Depends(policy("incident.report"))):
        raw = raw_of(request)
        title, description = f.get("title", ""), f.get("description", "").replace("\r\n", "\n")
        try:
            view = app.state.workflow.report(raw, title, description)
        except IdentityError as exc:
            return report_page(info, raw, str(exc), title[:200], description[:5000], status_of(str(exc)))
        return redirect(f"/ui/incidents/{view.incident_id}")

    @app.get("/ui/incidents")
    def incident_list(request: Request, info=Depends(policy("incident.read_own"))):
        everyone = can(info, "incident.read")
        with tenant_tx(info) as c:
            rows = c.execute(LIST_ALL).fetchall() if everyone else c.execute(LIST_OWN, (info.user_id,)).fetchall()
        if rows:
            body_rows = join(render('<tr><td><a href="/ui/incidents/$id">$title</a></td><td>$state</td>'
                                    '<td>$status</td><td>$at</td></tr>', id=r[0], title=r[1], state=r[3],
                                    status=r[2], at=_when(r[4])) for r in rows)
            table = render('<table><caption>$cap</caption><thead><tr><th scope="col">Title</th>'
                           '<th scope="col">Workflow state</th><th scope="col">Incident</th>'
                           '<th scope="col">Reported</th></tr></thead><tbody>$rows</tbody></table>',
                           cap="The 50 newest incidents" if everyone else "Your incidents", rows=body_rows)
        else:
            table = render("<p>No incidents yet.</p>")
        return page("All incidents" if everyone else "My incidents", table, info, raw_of(request))

    def citations_html(info, view) -> Html:
        if not view.citations:
            return render("<p>No citations.</p>")
        with tenant_tx(info) as c:
            rows = c.execute(CITED, (list(view.citations),)).fetchall()
            # Showing approved runbook text is a read of knowledge: audited with ids and counts only.
            chain.append(c, keys(), info.tenant_id, "CITATIONS_READ", actor_id=info.user_id,
                         target_type="workflow_run", target_id=view.run_id,
                         payload={"cited": len(view.citations), "shown": len(rows)})
        found = {r[0]: r for r in rows}
        items = []
        for cid in view.citations:
            row = found.get(cid)
            if row is None:  # another department's runbook: the id only, never its text
                items.append(render('<li><span class="code">$id</span>: you may not read this source.</li>', id=cid))
            else:
                snippet = row[2] if len(row[2]) <= SNIPPET_CHARS else row[2][:SNIPPET_CHARS] + "..."
                items.append(render('<li><p><strong>$title</strong> (untrusted document text, shown as text)</p>'
                                    '<blockquote class="text">$snippet</blockquote></li>',
                                    title=row[1], snippet=snippet))
        return render("<ol>$items</ol>", items=join(items))

    def decision_form(view, raw, error=None) -> Html:
        prefix = f"d-{view.incident_id}"
        return render(
            '<form method="post" action="/ui/incidents/$iid/decision">$csrf'
            '<input type="hidden" name="action_hash" value="$hash">$code'
            '<button type="submit" name="decision" value="approve">Approve</button> '
            '<button type="submit" name="decision" value="reject" class="secondary">Reject</button></form>',
            iid=view.incident_id, csrf=hidden_csrf(raw, settings), hash=view.action_hash or "",
            code=field("Code from your authenticator", "code", prefix=prefix, error=error,
                       hint="Every decision needs a new code. Each code works once.",
                       attrs=Html(' inputmode="numeric" autocomplete="one-time-code" maxlength="6" required')))

    def action_html(view) -> Html:
        action = view.action or {}
        args = action.get("args") or {}
        return render(
            '<dl><dt>Action</dt><dd>$tool</dd><dt>Service</dt><dd>$service</dd><dt>Environment</dt><dd>$env</dd>'
            '<dt>Risk</dt><dd>$risk</dd><dt>Target id</dt><dd class="code">$target</dd>'
            '<dt>Approval status</dt><dd>$status</dd><dt>Expires</dt><dd>$expires</dd>'
            '<dt>Action hash</dt><dd class="code">$hash</dd></dl>',
            tool=action.get("tool", ""), service=args.get("service", ""), env=action.get("environment", ""),
            risk=view.risk or "", target=action.get("target_id", ""), status=view.approval_status or "",
            expires=_when(view.expires_at), hash=view.action_hash or "")

    def incident_page(request, info, iid, errors=None, status=200, raw=None):
        raw = raw or raw_of(request)
        errors = errors or {}
        view = app.state.workflow.status(raw, iid)  # NOT_FOUND for another tenant's or another employee's incident
        with tenant_tx(info) as c:
            text = c.execute(INCIDENT_TEXT, (view.incident_id,)).fetchone()
        parts = [alert(next(iter(errors.values()), None)),
                 render('<h2>What was reported</h2><p><strong>$title</strong></p><div class="text">$desc</div>'
                        '<dl><dt>Workflow state</dt><dd id="state">$state</dd><dt>Incident</dt><dd>$istatus</dd>'
                        '<dt>Reported</dt><dd>$at</dd></dl>',
                        title=text[0], desc=text[1] or "(no description)", state=view.state,
                        istatus=view.incident_status, at=_when(text[2]))]
        if can(info, "incident.read"):
            parts.append(render(
                '<h2>Investigation</h2><dl><dt>Route</dt><dd>$route</dd><dt>Service</dt><dd>$service</dd>'
                '<dt>Environment</dt><dd>$env</dd><dt>Observed state</dt><dd>$observed</dd>'
                '<dt>Recommendation</dt><dd>$rec</dd><dt>Stop code</dt><dd>$stop</dd></dl><h3>Citations</h3>$cites',
                route=view.route or "-", service=view.service or "-", env=view.environment or "-",
                observed=view.observed_state or "-", rec=view.recommendation or "-", stop=view.stop_code or "-",
                cites=citations_html(info, view)))
            if can(info, "incident.investigate") and view.state in ("REPORTED", "ROUTED"):
                err = errors.get("investigate")
                parts.append(render(
                    '<h2>Investigate</h2><form method="post" action="/ui/incidents/$iid/investigate">$csrf$service'
                    '$env<button type="submit">Investigate</button></form>',
                    iid=view.incident_id, csrf=hidden_csrf(raw, settings),
                    service=field("Service", "service", prefix="inv", error=err,
                                  hint="For example payments-api. Lowercase letters, digits and hyphens.",
                                  attrs=Html(' maxlength="40" required')),
                    env=select("Environment", "environment", ENVIRONMENTS, prefix="inv")))
            if can(info, "action.request") and view.state == "INVESTIGATED" and view.recommendation == "RESTART":
                parts.append(render(
                    '<h2>Request the restart</h2><p>A person who did not request it must approve it.</p>$err'
                    '<form method="post" action="/ui/incidents/$iid/request-action">$csrf'
                    '<button type="submit">Request the restart</button></form>',
                    iid=view.incident_id, csrf=hidden_csrf(raw, settings),
                    err=render('<p class="error">Error: $m</p>', m=message(errors["request"]))
                    if errors.get("request") else NOTHING))
            if view.approval_id is not None:
                parts.append(render("<h2>Approval</h2>$action", action=action_html(view)))
                if view.state == "AWAITING_APPROVAL" and view.approval_status == "PENDING":
                    parts.append(render("<h3>Decide</h3>$form", form=decision_form(view, raw, errors.get("decide"))))
            if view.execution_id is not None:
                parts.append(render("<h2>Execution</h2><p>Status: $s</p>", s=view.execution_status or ""))
        return page("Incident", join(parts), info, raw, status)

    @app.get("/ui/incidents/{incident_id}")
    def incident_detail(incident_id: uuid.UUID, request: Request, info=Depends(policy("incident.read_own"))):
        return incident_page(request, info, incident_id)

    @app.post("/ui/incidents/{incident_id}/investigate")
    def investigate_submit(incident_id: uuid.UUID, request: Request, f: dict = Depends(form),
                           info=Depends(policy("incident.investigate"))):
        try:
            app.state.workflow.investigate(raw_of(request), incident_id, f.get("service", "")[:40],
                                           f.get("environment", "")[:20])
        except IdentityError as exc:
            return incident_page(request, info, incident_id, {"investigate": str(exc)}, status_of(str(exc)))
        return redirect(f"/ui/incidents/{incident_id}")

    @app.post("/ui/incidents/{incident_id}/request-action")
    def request_submit(incident_id: uuid.UUID, request: Request, info=Depends(policy("action.request"))):
        try:
            app.state.workflow.request_action(raw_of(request), incident_id)
        except IdentityError as exc:
            return incident_page(request, info, incident_id, {"request": str(exc)}, status_of(str(exc)))
        return redirect(f"/ui/incidents/{incident_id}")

    @app.post("/ui/incidents/{incident_id}/decision")
    def decision_submit(incident_id: uuid.UUID, request: Request, f: dict = Depends(form),
                        info=Depends(policy("incident.read"))):
        # A fresh TOTP code for every decision (rate limited per user, AUTH-04). The session rotates on success, so
        # the new cookie goes out with every answer from here on. The approvals service then checks the environment's
        # decide permission, the requester, the hash and the expiry (APR-01, 02, 06, 07, MFA-06).
        code, decision = f.get("code", "")[:64], f.get("decision", "")
        if decision not in ("approve", "reject"):
            return incident_page(request, info, incident_id, {"decide": "INPUT_INVALID"}, 400)
        try:
            raw = limited_secret(request, info, lambda s: app.state.svc.verify_totp(s, code))
        except IdentityError as exc:
            return incident_page(request, info, incident_id, {"decide": str(exc)}, status_of(str(exc)))
        try:
            app.state.workflow.decide(raw, incident_id, decision == "approve", f.get("action_hash", "")[:64])
        except IdentityError as exc:
            fresh = app.state.svc.validate(raw)
            return with_cookie(incident_page(request, fresh, incident_id, {"decide": str(exc)},
                                             status_of(str(exc)), raw=raw), raw)
        return redirect(f"/ui/incidents/{incident_id}", raw)

    @app.get("/ui/approvals")
    def approvals(request: Request, info=Depends(policy("incident.read"))):
        raw = raw_of(request)
        with tenant_tx(info) as c:
            ids = [r[0] for r in c.execute(AWAITING).fetchall()]
        sections = []
        for iid in ids:
            view = app.state.workflow.status(raw, iid)  # also moves an expired request to EXPIRED
            if view.state != "AWAITING_APPROVAL" or view.approval_status != "PENDING":
                continue
            with tenant_tx(info) as c:
                title = c.execute(INCIDENT_TEXT, (iid,)).fetchone()[0]
            sections.append(render(
                '<section class="decision" aria-labelledby="h-$iid"><h2 id="h-$iid">$title</h2>'
                '<p><a href="/ui/incidents/$iid">Open the incident</a></p>$action<h3>Evidence</h3>$cites'
                '<h3>Decide</h3>$form</section>',
                iid=iid, title=title, action=action_html(view), cites=citations_html(info, view),
                form=decision_form(view, raw)))
        body = join(sections) if sections else render("<p>Nothing is waiting for a decision.</p>")
        return page("Pending decisions", body, info, raw)


def error_page(code: str, status: int) -> HTMLResponse:
    """The page for a refusal before any route ran (no session, wrong role, rate limit). The code is shown as text."""
    link = render('<p><a href="/ui/login">Sign in</a></p>') if status == 401 else \
        render('<p><a href="/ui/">Back to the home page</a></p>')
    body = render('<p>$msg</p><p>Code: <span class="code" id="error-code">$code</span></p>$link',
                  msg=message(code), code=code, link=link)
    nav = render('<nav aria-label="Main"><ul><li><a href="/ui/">Home</a></li></ul></nav>')
    title = "Please sign in" if status == 401 else "Not allowed" if status == 403 else "Request refused"
    return HTMLResponse(render(PAGE, title=title, nav=nav, body=body), status_code=status)


def _when(value) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if isinstance(value, datetime) else "-"
