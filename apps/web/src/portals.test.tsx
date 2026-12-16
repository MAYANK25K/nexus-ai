import { act, cleanup, render, renderHook, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { call, explain, whenSignedOut } from './api'
import { App } from './App'
import { useLoad } from './hooks'
import Help, { split } from './portals/Help'
import Approvals from './portals/Approvals'
import Admin from './portals/Admin'
import Audit from './portals/Audit'
import Operations from './portals/Operations'
import type { AuditCheck, Detail, Me } from './types'

// The test browser (jsdom) has no modal dialogs and a closed dialog cannot take focus, so open it like a browser.
HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) { this.open = true }
HTMLDialogElement.prototype.close ??= function (this: HTMLDialogElement) { this.open = false }

type Sent = { method: string; path: string; body: any; csrf: string | undefined }
let sent: Sent[] = []
let answers: Record<string, unknown> = {}
const reply = (status: number, body?: unknown) => ({ status, body })

beforeEach(() => {
  sent = []
  answers = {}
  window.history.replaceState(null, '', '/app/')
  vi.stubGlobal('fetch', async (path: string, init: RequestInit) => {
    const headers = init.headers as Record<string, string>
    sent.push({ method: init.method!, path, body: init.body ? JSON.parse(init.body as string) : undefined, csrf: headers['X-CSRF-Token'] })
    let answer = answers[`${init.method} ${path}`] as any
    if (typeof answer === 'function') answer = answer()
    if (answer === undefined) answer = reply(404, { code: 'NOT_FOUND' })
    const { status, body } = 'status' in answer && Object.keys(answer).length === 2 ? answer : { status: 200, body: answer }
    return new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
  })
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

const ID = '11111111-2222-4333-8444-555555555555'
const HASH = 'ab12cd34'.repeat(8)
const me = (role: Me['role'], more: Partial<Me> = {}): Me & { csrf_token: string } => ({
  user_id: 'u', role, email: 'mina@example.test', organisation: 'Acme', simulated: true, mfa_verified: true,
  mfa_enrolled: true, csrf_token: 'token-1', ...more,
})
const soon = () => new Date(Date.now() + 20 * 60000).toISOString()
const ago = () => new Date(Date.now() - 5 * 60000).toISOString()

function detail(more: Partial<Detail> = {}): Detail {
  return {
    incident_id: ID, title: 'Checkout fails', description: 'HTTP 503', state: 'AWAITING_APPROVAL', incident_status: 'OPEN',
    created_at: ago(), timeline: [{ code: 'INCIDENT_REPORTED', at: ago() }], reporter: 'ana@example.test',
    service: 'payments-api', environment: 'PRODUCTION', observed_state: 'DEGRADED', recommendation: 'RESTART', stop_code: null,
    sources: [{ id: 's', title: 'Runbook', text: 'Restart once.' }],
    approval: {
      id: 'a', status: 'PENDING', risk: 'HIGH', action_hash: HASH, expires_at: soon(), requested_at: ago(),
      action: { tool: 'service.restart', args: { service: 'payments-api', environment: 'PRODUCTION' }, environment: 'PRODUCTION', target_id: 't', risk: 'HIGH' },
      requested_by: 'omar@example.test', decided_by: null, decided_at: null, can_decide: true, blocked_by: null,
    },
    execution: null, ...more,
  }
}
function serve(d: Detail) {
  answers['GET /incidents'] = { everyone: true, incidents: [{
    incident_id: ID, title: d.title, incident_status: 'OPEN', state: d.state, created_at: d.created_at, updated_at: d.created_at,
    reporter: d.reporter, service: d.service, environment: d.environment, recommendation: d.recommendation, risk: 'HIGH',
    requested_at: d.approval?.requested_at, expires_at: d.approval?.expires_at, requested_by: d.approval?.requested_by, approval_status: d.approval?.status }] }
  answers[`GET /incidents/${ID}/detail`] = () => ({ ...d })
  answers[`GET /incidents/${ID}`] = { state: d.state }
}
const posts = () => sent.filter((s) => s.method !== 'GET').map((s) => s.path)

// Approving
test('approving needs the tick and a code, checks the code first and sends the hash on the screen', async () => {
  serve(detail())
  answers['POST /auth/mfa/verify'] = { mfa_verified: true, csrf_token: 'token-2' }
  answers[`POST /incidents/${ID}/decision`] = {}
  const user = userEvent.setup()
  render(<Approvals />)
  await screen.findByRole('heading', { name: 'Restart payments-api?' })
  await user.click(screen.getByRole('button', { name: 'Approve restart' }))
  const box = screen.getByRole('dialog', { hidden: true })
  const go = within(box).getByRole('button', { name: 'Approve restart', hidden: true })
  expect(box.textContent).toContain('service.restart · payments-api · production')
  await user.type(within(box).getByLabelText('Your sign-in code'), '123456')
  expect(go).toHaveProperty('disabled', true)
  await user.click(within(box).getByRole('checkbox', { hidden: true }))
  expect(go).toHaveProperty('disabled', false)
  await user.click(go)
  await waitFor(() => expect(posts()).toEqual(['/auth/mfa/verify', `/incidents/${ID}/decision`]))
  const decision = sent.find((s) => s.path.endsWith('/decision'))!
  expect(decision.body).toEqual({ approve: true, action_hash: HASH })
  expect(decision.csrf).toBe('token-2')
})

test('pressing Approve twice sends one decision', async () => {
  serve(detail())
  answers['POST /auth/mfa/verify'] = { mfa_verified: true, csrf_token: 'token-2' }
  answers[`POST /incidents/${ID}/decision`] = {}
  const user = userEvent.setup()
  render(<Approvals />)
  await user.click(await screen.findByRole('button', { name: 'Approve restart' }))
  const box = screen.getByRole('dialog', { hidden: true })
  await user.type(within(box).getByLabelText('Your sign-in code'), '123456')
  await user.click(within(box).getByRole('checkbox', { hidden: true }))
  const form = box.querySelector('form')!
  await act(async () => {
    // two submits in the same moment, as a keyboard repeat or a very fast double click would send
    form.requestSubmit()
    form.requestSubmit()
  })
  await waitFor(() => expect(posts()).toContain(`/incidents/${ID}/decision`))
  expect(posts()).toEqual(['/auth/mfa/verify', `/incidents/${ID}/decision`])
})

test('a wrong code sends no decision and says so', async () => {
  serve(detail())
  answers['POST /auth/mfa/verify'] = reply(400, { code: 'MFA_INVALID' })
  const user = userEvent.setup()
  render(<Approvals />)
  await user.click(await screen.findByRole('button', { name: 'Reject' }))
  const box = screen.getByRole('dialog', { hidden: true })
  await user.type(within(box).getByLabelText('Your sign-in code'), '000000')
  await user.click(within(box).getByRole('button', { name: 'Reject', hidden: true }))
  await waitFor(() => expect(within(box).getByRole('alert', { hidden: true }).textContent).toContain('That code is not right'))
  expect(posts()).toEqual(['/auth/mfa/verify'])
})

test('a request you may not decide, or that ran out of time, cannot be pressed', async () => {
  const d = detail()
  serve({ ...d, approval: { ...d.approval!, can_decide: false, blocked_by: 'SELF_APPROVAL' } })
  render(<Approvals />)
  expect(await screen.findByRole('button', { name: 'Approve restart' })).toHaveProperty('disabled', true)
  expect(screen.getByText(/another person must decide/)).toBeTruthy()
  cleanup()
  serve({ ...d, approval: { ...d.approval!, expires_at: ago() } })
  render(<Approvals />)
  expect(await screen.findByRole('button', { name: 'Approve restart' })).toHaveProperty('disabled', true)
  expect(screen.getByRole('button', { name: 'Reject' })).toHaveProperty('disabled', true)
})

test('a request that ran out of time while the page was open never says "Expired left to answer"', async () => {
  const d = detail()
  serve({ ...d, approval: { ...d.approval!, expires_at: ago(), can_decide: false } })
  render(<Operations />)
  await screen.findByText(/The time to answer has run out/)
  const line = screen.getByRole('list', { name: 'Where it is now' })
  expect(line.textContent).toContain('Time to answer ran out')
  expect(document.body.textContent).not.toMatch(/Expired (left|to answer)/)
})

test('a slow old answer never replaces a newer one', async () => {
  const later: ((r: Response) => void)[] = []
  vi.stubGlobal('fetch', () => new Promise<Response>((resolve) => { later.push(resolve) }))
  const answer = (value: string) => new Response(JSON.stringify({ value }), { headers: { 'content-type': 'application/json' } })
  const { result } = renderHook(() => useLoad<{ value: string }>('/news'))
  await waitFor(() => expect(later).toHaveLength(1))
  void act(() => { void result.current.reload() })
  await waitFor(() => expect(later).toHaveLength(2))
  await act(async () => { later[1]!(answer('new')) })
  await waitFor(() => expect(result.current.data?.value).toBe('new'))
  await act(async () => { later[0]!(answer('old')) })
  expect(result.current.data?.value).toBe('new')
})

test('an unknown result offers no way to run it again', async () => {
  serve(detail({ state: 'UNKNOWN' }))
  render(<Operations />)
  expect(await screen.findByText(/never repeated by itself/)).toBeTruthy()
  expect(screen.queryByRole('button', { name: /Ask|Approve|Restart/ })).toBeNull()
})

test('web-02: text from people and documents is shown as text', async () => {
  const bad = '<img src=x onerror="window.hacked=1"><script>window.hacked=1</script>'
  serve(detail({ title: bad, description: bad, sources: [{ id: 's', title: bad, text: bad }] }))
  const user = userEvent.setup()
  const { container } = render(<Approvals />)
  await user.click(await screen.findByText('Why a restart is suggested'))
  expect(container.querySelectorAll('img, script')).toHaveLength(0)
  expect(container.textContent!.split(bad).length).toBeGreaterThan(4)
})

test('on a phone nothing is opened, and so nothing is recorded as read, before someone chooses it', async () => {
  serve(detail())
  vi.stubGlobal('matchMedia', () => ({ matches: true, addEventListener() {}, removeEventListener() {} }))
  const user = userEvent.setup()
  for (const Portal of [Approvals, Operations]) {
    sent = []
    window.history.replaceState(null, '', '/app/')
    render(<Portal />)
    const row = await screen.findByRole('button', { name: /Checkout fails/ })
    expect(sent.map((s) => s.path)).toEqual(['/incidents'])
    await user.click(row)
    await screen.findByRole('list', { name: 'Where it is now' })
    expect(sent.map((s) => s.path)).toContain(`/incidents/${ID}/detail`)
    cleanup()
  }
})

test('the line marks one place: where the problem is now, or where it stopped', async () => {
  for (const [state, here, name] of [['INVESTIGATED', 'now', 'Approval'], ['AWAITING_APPROVAL', 'now', 'Approval'], ['EXECUTING', 'now', 'Restart'],
    ['REJECTED', 'bad', 'Approval'], ['EXPIRED', 'bad', 'Approval'], ['UNKNOWN', 'bad', 'Restart'], ['FAILED', 'bad', 'Healthy']] as const) {
    serve(detail({ state }))
    render(<Operations />)
    const line = await screen.findByRole('list', { name: 'Where it is now' })
    const marked = line.querySelectorAll('.now, .bad')
    expect(marked).toHaveLength(1)
    expect(marked[0]!.className).toBe(here)
    expect(marked[0]!.querySelector('b')!.textContent).toBe(name)
    // the same news for a screen reader, which cannot see the colour
    expect(line.querySelectorAll('.done .sr, .todo .sr, .bad .sr').length).toBe(line.querySelectorAll('li:not(.now)').length)
    if (here === 'bad') expect(marked[0]!.textContent).toContain('Stopped here')
    cleanup()
  }
  serve(detail({ state: 'VERIFIED' }))
  render(<Operations />)
  expect((await screen.findByRole('list', { name: 'Where it is now' })).querySelectorAll('.done')).toHaveLength(5)
})

// Session
test('a change is never sent twice, a read is tried once more with the new session', async () => {
  const out = vi.fn()
  whenSignedOut(out)
  answers['GET /me'] = me('MANAGER')
  answers['POST /x'] = reply(401, { code: 'SESSION_INVALID' })
  await expect(call('POST', '/x', {})).rejects.toMatchObject({ code: 'SESSION_INVALID' })
  expect(posts()).toEqual(['/x'])
  expect(out).toHaveBeenCalledTimes(1)
  let first = true
  answers['GET /y'] = () => { const r = first ? reply(401, { code: 'SESSION_INVALID' }) : { ok: 1 }; first = false; return r }
  expect(await call('GET', '/y')).toEqual({ ok: 1 })
  expect(out).toHaveBeenCalledTimes(1)
})

test('an error page from a proxy is a server problem, not a mistake in the form', async () => {
  vi.stubGlobal('fetch', async () => new Response('<html>Bad gateway</html>', { status: 502, headers: { 'content-type': 'text/html' } }))
  const wrong = await call('POST', '/x', {}).catch((e) => e)
  expect(wrong).toMatchObject({ code: 'SERVER_ERROR', status: 502 })
  expect(explain(wrong)).toContain('server had a problem')
  // a body that says it is JSON but is empty must not become an unexplained crash either
  vi.stubGlobal('fetch', async () => new Response('', { status: 400, headers: { 'content-type': 'application/json' } }))
  expect(await call('POST', '/x', {}).catch((e) => e)).toMatchObject({ code: 'INPUT_INVALID', status: 400 })
})

test('nothing of the last session is kept: the CSRF token goes when the session ends or the person signs out', async () => {
  const lastToken = () => sent.filter((s) => s.method !== 'GET').at(-1)!.csrf
  answers['POST /login'] = { csrf_token: 'old-token' }
  answers['POST /x'] = reply(401, { code: 'SESSION_INVALID' })
  answers['POST /y'] = {}
  await call('POST', '/login', {})
  await call('POST', '/y', {})
  expect(lastToken()).toBe('old-token')
  await call('POST', '/x', {}).catch(() => {})
  await call('POST', '/y', {})
  expect(lastToken()).toBeUndefined()

  await call('POST', '/login', {})
  answers['GET /me'] = me('EMPLOYEE')
  answers['GET /incidents'] = { incidents: [], everyone: false }
  answers['POST /auth/logout'] = {}
  const user = userEvent.setup()
  render(<App />)
  await user.click(await screen.findByRole('button', { name: 'Sign out' }))
  await screen.findByRole('heading', { name: 'Sign in' })
  await call('POST', '/y', {})
  expect(lastToken()).toBeUndefined()
})

test('when the session ends under an open page, the person is told why; a visit without a session is not', async () => {
  answers['GET /me'] = reply(401, { code: 'SESSION_INVALID' })
  render(<App />)
  await screen.findByRole('heading', { name: 'Sign in' })
  expect(screen.queryByText(/session ended/)).toBeNull()
  cleanup()
  answers['GET /me'] = me('EMPLOYEE')
  answers['GET /incidents'] = { incidents: [], everyone: false }
  answers['POST /x'] = reply(401, { code: 'SESSION_INVALID' })
  render(<App />)
  await screen.findByText('No open requests')
  await act(async () => { await call('POST', '/x', {}).catch(() => {}) })
  await screen.findByRole('heading', { name: 'Sign in' })
  expect(screen.getByText(/session ended/)).toBeTruthy()
})

test('a manager sees no portal before the sign-in code, an employee needs none', async () => {
  answers['GET /me'] = me('MANAGER', { mfa_verified: false })
  render(<App />)
  expect(await screen.findByRole('heading', { name: 'Your sign-in code' })).toBeTruthy()
  expect(sent.map((s) => s.path)).toEqual(['/me'])
  cleanup()
  answers['GET /me'] = me('EMPLOYEE', { mfa_verified: false, mfa_enrolled: false })
  answers['GET /incidents'] = { incidents: [], everyone: false }
  render(<App />)
  expect(await screen.findByRole('heading', { name: 'How can we help, Mina?' })).toBeTruthy()
})

// Recovery codes
const SPARE = 'ABCDE-FGHIJ-KLMNO-PQRST'
async function lostPhone() {
  answers['GET /me'] = me('MANAGER', { mfa_verified: false })
  const user = userEvent.setup()
  render(<App />)
  await screen.findByRole('heading', { name: 'Your sign-in code' })
  await user.click(screen.getByRole('button', { name: 'Lost your phone? Use a recovery code' }))
  await screen.findByRole('heading', { name: 'Use a recovery code' })
  return user
}

test('a recovery code signs in, and the next step is the setup of a new phone', async () => {
  const user = await lostPhone()
  const go = screen.getByRole('button', { name: 'Continue' })
  await user.type(screen.getByLabelText('Recovery code'), 'ABCDE-FGHIJ')
  expect(go).toHaveProperty('disabled', true)
  await user.type(screen.getByLabelText('Recovery code'), '-KLMNO-PQRST')
  expect(go).toHaveProperty('disabled', false)
  // the server has revoked the phone, so the page now sees an account without one
  answers['POST /auth/mfa/recovery'] = () => {
    answers['GET /me'] = me('MANAGER', { mfa_verified: false, mfa_enrolled: false })
    return { mfa_verified: false, csrf_token: 'token-9' }
  }
  await user.click(go)
  await screen.findByRole('heading', { name: 'Set up your sign-in code' })
  const call1 = sent.find((s) => s.path === '/auth/mfa/recovery')!
  expect(call1.method).toBe('POST')
  expect(call1.body).toEqual({ code: SPARE })
})

test('a wrong recovery code gets a plain message and nothing else happens', async () => {
  const user = await lostPhone()
  answers['POST /auth/mfa/recovery'] = reply(401, { code: 'MFA_INVALID' })
  await user.type(screen.getByLabelText('Recovery code'), SPARE)
  await user.click(screen.getByRole('button', { name: 'Continue' }))
  const alert = await screen.findByText(/recovery code is not right/)
  expect(alert.textContent).not.toContain('Wait for the next code')
  expect(screen.getByRole('heading', { name: 'Use a recovery code' })).toBeTruthy()
  expect(posts()).toEqual(['/auth/mfa/recovery'])
})

test('from the recovery code a person can go back to the 6-digit code', async () => {
  const user = await lostPhone()
  await user.click(screen.getByRole('button', { name: 'Back to the 6-digit code' }))
  expect(await screen.findByRole('heading', { name: 'Your sign-in code' })).toBeTruthy()
  expect(screen.queryByLabelText('Recovery code')).toBeNull()
})

test('nothing secret is kept in browser storage', async () => {
  answers['GET /me'] = me('EMPLOYEE')
  answers['GET /incidents'] = { incidents: [], everyone: false }
  render(<App />)
  await screen.findByText('No open requests')
  expect(localStorage.length + sessionStorage.length).toBe(0)
})

test('a page left alone stops asking, so the server can sign the person out', async () => {
  vi.useFakeTimers()
  try {
    window.dispatchEvent(new Event('pointerdown'))
    serve(detail())
    render(<Approvals />)
    await act(() => vi.advanceTimersByTimeAsync(100)) // the page is drawn, its timers start
    await act(() => vi.advanceTimersByTimeAsync(60_000))
    expect(sent.length).toBeGreaterThan(10)
    await act(() => vi.advanceTimersByTimeAsync(5 * 60_000))
    const before = sent.length
    await act(() => vi.advanceTimersByTimeAsync(30 * 60_000))
    expect(sent.length).toBe(before)
    window.dispatchEvent(new Event('keydown'))
    await act(() => vi.advanceTimersByTimeAsync(15_000))
    expect(sent.length).toBeGreaterThan(before)
  } finally {
    vi.useRealTimers()
  }
})

// Admin
test('changing a role asks for the code first, then the password, then changes the role; every column has a name', async () => {
  const person = (id: string, email: string, role: string, you = false) => ({
    user_id: id, email, role, status: 'active', mfa: true, reset_id: null, reset_effective_at: null, you })
  answers['GET /admin/users'] = { users: [person('a', 'nina@example.test', 'ORG_ADMIN', true), person('b', 'omar@example.test', 'MANAGER')] }
  answers['POST /auth/mfa/verify'] = { mfa_verified: true, csrf_token: 'fresh' }
  answers['POST /auth/reauth'] = {}
  answers['PUT /admin/users/b/role'] = {}
  const user = userEvent.setup()
  render(<Admin me={me('ORG_ADMIN')} />)
  expect(await screen.findByRole('columnheader', { name: 'Actions' })).toBeTruthy()
  expect(screen.getAllByRole('columnheader')).toHaveLength(5)
  await user.click(screen.getByRole('button', { name: 'Change omar@example.test' }))
  const box = screen.getByRole('dialog', { hidden: true })
  await user.click(within(box).getByRole('button', { name: 'Change role', hidden: true }))
  await user.selectOptions(within(box).getByLabelText('New role'), 'AUDITOR')
  await user.type(within(box).getByLabelText('Your password'), 'a long password')
  await user.type(within(box).getByLabelText('Your sign-in code'), '123456')
  await user.click(within(box).getByRole('button', { name: 'Change role to Auditor', hidden: true }))
  await waitFor(() => expect(posts()).toEqual(['/auth/mfa/verify', '/auth/reauth', '/admin/users/b/role']))
  expect(sent.find((s) => s.path === '/admin/users/b/role')!.body).toEqual({ role: 'AUDITOR' })
  expect(sent.find((s) => s.path === '/admin/users/b/role')!.csrf).toBe('fresh')
  await within(box).findByText(/now Auditor and was signed out everywhere/, {}, { timeout: 2000 })
})

// Audit
const check = (more: Partial<AuditCheck>): AuditCheck => ({
  checked_at: ago(), events: 2, chain_ok: true, anchors: 'OK', findings: [], finding_count: 0, last_anchored_seq: 1,
  unanchored_events: 1, last_anchor_at: ago(), rejected_anchors: 0, key_fingerprints: ['ab'.repeat(32)], ...more,
})
async function audited(c: AuditCheck) {
  const event = { at: ago(), actor: null, actor_id: null, action: 'ROLE_CHANGED', target_type: null, target_id: null, payload: {}, event_hash: 'f' }
  answers['GET /audit/events?limit=50'] = { total: 2, events: [{ ...event, seq: 2 }, { ...event, seq: 1 }] }
  answers['POST /audit/check'] = c
  const user = userEvent.setup()
  render(<Audit me={me('AUDITOR')} />)
  await waitFor(() => expect(screen.getAllByText('Not checked')).toHaveLength(2))
  expect(screen.queryByText('Record verified')).toBeNull()
  await act(async () => { await user.click(screen.getByRole('button', { name: 'Check it now' })) })
  await screen.findByRole('button', { name: 'Run a new check' })
}

test('the audit portal says verified only with outside proof, and marks what is not covered yet', async () => {
  await audited(check({}))
  expect(screen.getByText('Record verified')).toBeTruthy()
  expect(screen.getByRole('button', { name: 'Event 2, Role changed' })).toBeTruthy()
  expect(screen.getAllByText('✓ Anchored')).toHaveLength(1)
  expect(screen.getAllByText('● Not yet anchored')).toHaveLength(1)
  for (const c of [check({ anchors: 'NOT_ANCHORED', last_anchored_seq: null }), check({ anchors: 'TRUST_LIST_UNREADABLE', last_anchored_seq: null }),
    check({ rejected_anchors: 1 })]) {
    cleanup()
    await audited(c)
    expect(screen.queryByText('Record verified')).toBeNull()
    expect(screen.getByText('No complete outside proof')).toBeTruthy()
  }
})

test('a changed record is never shown as anchored', async () => {
  await audited(check({ chain_ok: false, findings: [{ seq: 2, code: 'HASH_MISMATCH' }], finding_count: 1 }))
  expect(screen.getByText('The record was changed')).toBeTruthy()
  expect(screen.queryByText('✓ Anchored')).toBeNull()
  expect(screen.getByText('× Does not match')).toBeTruthy()
})

test('an employee is not told that IT is looking before anyone has', async () => {
  window.history.replaceState(null, '', `/app/incident/${ID}`)
  const mine = { incident_id: ID, title: 'Checkout fails', description: '', incident_status: 'OPEN', created_at: ago(), timeline: [] }
  for (const [state, head] of [['REPORTED', 'Sent to IT'], ['INVESTIGATED', 'IT is looking at this'], ['VERIFIED', 'This is fixed']]) {
    answers['GET /incidents'] = { everyone: false, incidents: [{ ...mine, state, updated_at: ago() }] }
    answers[`GET /incidents/${ID}/detail`] = { ...mine, state }
    render(<Help me={me('EMPLOYEE')} />)
    expect(await screen.findByRole('heading', { name: head })).toBeTruthy()
    cleanup()
  }
})

// Help
test('sending a request twice in the same moment makes one request', async () => {
  answers['GET /incidents'] = { everyone: false, incidents: [] }
  answers['POST /incidents'] = { incident_id: ID }
  answers[`GET /incidents/${ID}/detail`] = { incident_id: ID, title: 'x', description: '', state: 'REPORTED', incident_status: 'OPEN', created_at: ago(), timeline: [] }
  const user = userEvent.setup()
  render(<Help me={me('EMPLOYEE')} />)
  await user.type(await screen.findByLabelText('What is wrong, and since when?'), 'VPN drops')
  const form = screen.getByRole('button', { name: 'Send to IT' }).closest('form')!
  await act(async () => { form.requestSubmit(); form.requestSubmit() })
  await waitFor(() => expect(posts()).toContain('/incidents'))
  expect(posts().filter((p) => p === '/incidents')).toHaveLength(1)
})

test('one message becomes a title and a description that the server accepts', () => {
  expect(split(' VPN drops ')).toEqual({ title: 'VPN drops', description: '' })
  expect(split('VPN drops\nsince 9:00')).toEqual({ title: 'VPN drops', description: 'VPN drops\nsince 9:00' })
  const long = split('word '.repeat(60))
  expect(long.title.length).toBeLessThanOrEqual(120)
  expect(long.description).toBe('word '.repeat(60).trim())
  expect(split('x'.repeat(200)).title).toHaveLength(120)
  expect(split('a\tb').title).toBe('a b')
})
