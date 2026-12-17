// All requests to the server go through call(). The session lives in a cookie that scripts cannot read. The CSRF
// token (a second proof that the request comes from our own page) is kept in memory only, never in browser storage,
// and it changes whenever the session does.
let csrf = ''
let onSignedOut: () => void = () => {}

export class ApiError extends Error {
  code: string
  status: number
  retryAfter: number
  extra: Record<string, unknown>
  constructor(code: string, status: number, retryAfter = 0, extra: Record<string, unknown> = {}) {
    super(code)
    this.code = code
    this.status = status
    this.retryAfter = retryAfter
    this.extra = extra
  }
}

export function whenSignedOut(fn: () => void) {
  onSignedOut = fn
}

async function once<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {}
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (method !== 'GET' && csrf) headers['X-CSRF-Token'] = csrf
  let response: Response
  try {
    response = await fetch(path, {
      method, headers, credentials: 'same-origin', cache: 'no-store', redirect: 'error',
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  } catch {
    throw new ApiError('OFFLINE', 0)
  }
  const isJson = (response.headers.get('content-type') ?? '').startsWith('application/json')
  const data = isJson ? await response.json().catch(() => undefined) : undefined
  if (data && typeof data.csrf_token === 'string') csrf = data.csrf_token
  if (!response.ok) {
    // An error page from a proxy has no code. A server fault must not read like a mistake in the form.
    const code = data?.code ?? (response.status >= 500 ? 'SERVER_ERROR' : 'INPUT_INVALID')
    throw new ApiError(code, response.status, Number(response.headers.get('retry-after') ?? 0), data ?? {})
  }
  return data as T
}

/** Drops the CSRF token. It is called when a session ends, so the next person starts with nothing from the last. */
export function forgetSession() {
  csrf = ''
}

export async function call<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  try {
    return await once<T>(method, path, body)
  } catch (error) {
    if (!(error instanceof ApiError) || error.code !== 'SESSION_INVALID') throw error
    // Entering a sign-in code starts a new session, so a read that was already on its way can fail once with the old
    // one. We try such a read once more. A request that changes something is never sent twice.
    if (method === 'GET' && path !== '/me') {
      try {
        await once('GET', '/me')
        return await once<T>(method, path)
      } catch { /* really signed out */ }
    }
    forgetSession()
    onSignedOut()
    throw error
  }
}

const MESSAGES: Record<string, string> = {
  OFFLINE: 'The server did not answer. Nothing was changed as far as we know. Check the state before trying again.',
  INVALID_CREDENTIALS: 'The email address or the password is not right.',
  MFA_INVALID: 'That code is not right, or it was already used. Wait for the next code.',
  RECOVERY_INVALID: 'That recovery code is not right, or it was already used. Try another one.',
  MFA_REQUIRED: 'This needs a new code from your authenticator.',
  REAUTH_REQUIRED: 'This needs your password and a new code.',
  RATE_LIMITED: 'Too many tries. Wait a few minutes.',
  SESSION_INVALID: 'You were signed out. Sign in again.',
  FORBIDDEN: 'Your role may not do this.',
  SELF_APPROVAL: 'You asked for this action, so another person must decide.',
  NOT_PENDING: 'This request was already decided.',
  EXPIRED: 'This request has expired. Nothing ran.',
  HASH_MISMATCH: 'The action changed after you opened it. Reload and read it again.',
  STATE_CONFLICT: 'This incident has moved on. The page now shows the latest state.',
  NOT_FOUND: 'Not found.',
  MODEL_UNAVAILABLE: 'The assistant is not available. Nothing was proposed. You can try again.',
  MODEL_OUTPUT_INVALID: 'The assistant gave an answer we could not use. Nothing was proposed. You can try again.',
  TOOL_RATE_LIMITED: 'Too many checks in a short time. Wait a minute.',
  TOOL_CIRCUIT_OPEN: 'The service check is switched off for now after several failures.',
  TOOL_TIMEOUT: 'The service check took too long.',
  TOOL_FAILED: 'The service check failed. Nothing was changed. You can try again.',
  TOOL_OUTPUT_INVALID: 'The service check gave an answer we could not use. Nothing was changed.',
  ROUTE_NOT_ALLOWED: 'The assistant chose a step that is not allowed. Nothing was proposed.',
  LEAK_BLOCKED: 'The search stopped itself, because it met a text that you may not see. Please tell an administrator.',
  BUDGET_ITERATIONS: 'This request used up its step limit and was stopped on purpose.',
  BUDGET_TOOL_CALLS: 'This request used up its limit of service checks and was stopped on purpose.',
  BUDGET_TOKENS: 'This request used up its text limit and was stopped on purpose.',
  RESET_PENDING: 'A reset is already running for this person.',
  INPUT_INVALID: 'Something in the form is not valid. Check it and try again.',
  SERVER_ERROR: 'The server had a problem. Check the state before trying again.',
  INTERNAL_ERROR: 'The server had a problem. Check the state before trying again.',
  REQUEST_TOO_LARGE: 'This is too long to send. Please shorten the text.',
}

export function explain(error: unknown): string {
  if (!(error instanceof ApiError)) return 'Something went wrong on this page.'
  return MESSAGES[error.code] ?? `The request was refused (${error.code}).`
}
