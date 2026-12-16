import { useState, type FormEvent } from 'react'
import { ApiError, call, explain } from './api'
import { useOneAtATime } from './hooks'
import { QrCode } from './QrCode'
import type { Me } from './types'
import { CodeInput, Logo, Note, Problem } from './ui'

// The sign-in screens: password first, then the 6-digit code, or the first-time setup of that code.
// useSubmit gives each form its busy flag and error text and ignores a second press while one is running.
function useSubmit() {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const once = useOneAtATime()
  const run = (work: () => Promise<void>) => (e?: FormEvent) => {
    e?.preventDefault()
    return once(async () => {
      setBusy(true)
      setError('')
      try {
        await work()
      } catch (err) {
        setError(explain(err))
      } finally {
        setBusy(false)
      }
    })
  }
  return { busy, error, run }
}

export function SignIn({ me, ended, onDone, onSignOut }: {
  me: Me | null; ended: boolean; onDone: () => Promise<void>; onSignOut: () => void
}) {
  return (
    <main className="door">
      <section className="story">
        <Logo />
        <h2>One problem, one line, until it is fixed.</h2>
        <ol>
          <li><b>Report</b>Anyone says what is wrong, in their own words.</li>
          <li><b>Check</b>IT and NEXUS look at the service.</li>
          <li><b>Approve</b>A second person says yes before anything runs.</li>
          <li><b>Fixed</b>It is checked again, and every step is recorded.</li>
        </ol>
      </section>
      <div className="form">
        <div role="status">
          {ended && <Note tone="amb">You were signed out because your session ended. Sign in again to carry on.</Note>}
        </div>
        {!me ? <Password onDone={onDone} /> : me.mfa_enrolled ? <Code onDone={onDone} /> : <Enroll onDone={onDone} />}
        {me && <button type="button" className="link" onClick={onSignOut}>Use another account</button>}
      </div>
    </main>
  )
}

function Password({ onDone }: { onDone: () => Promise<void> }) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [tenants, setTenants] = useState<string[]>([])
  const [tenant, setTenant] = useState('')
  const { busy, error, run } = useSubmit()
  const submit = run(async () => {
    try {
      await call('POST', '/auth/login', { email, password, ...(tenant ? { tenant_id: tenant } : {}) })
    } catch (e) {
      if (e instanceof ApiError && e.code === 'TENANT_REQUIRED') {
        // The email belongs to several organisations. Show the choice and let the person press the button again.
        const found = e.extra.tenants as string[]
        setTenants(found)
        setTenant(found[0] ?? '')
        return
      }
      throw e
    }
    await onDone()
  })
  return (
    <form onSubmit={submit}>
      <h1>Sign in</h1>
      <label className="lb" htmlFor="email">Work email</label>
      <input id="email" className="field" type="email" autoComplete="username" required maxLength={254} autoFocus
        value={email} onChange={(e) => setEmail(e.target.value)} aria-describedby="signin-error" />
      <label className="lb" htmlFor="password">Password</label>
      <input id="password" className="field" type="password" autoComplete="current-password" required maxLength={1024}
        value={password} onChange={(e) => setPassword(e.target.value)} aria-describedby="signin-error" />
      {tenants.length > 0 && <>
        <label className="lb" htmlFor="tenant">You belong to more than one organisation. Choose one.</label>
        <select id="tenant" className="field" value={tenant} onChange={(e) => setTenant(e.target.value)}>
          {tenants.map((t) => <option key={t}>{t}</option>)}
        </select>
      </>}
      <Problem text={error} id="signin-error" />
      <button className="btn pri" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
    </form>
  )
}

function Code({ onDone }: { onDone: () => Promise<void> }) {
  const [code, setCode] = useState('')
  const [lost, setLost] = useState(false)
  const [spare, setSpare] = useState('')
  const { busy, error, run } = useSubmit()
  const again = useSubmit()
  const submit = run(async () => {
    try {
      await call('POST', '/auth/mfa/verify', { code })
    } catch (e) {
      setCode('')
      throw e
    }
    await onDone()
  })
  // The server ignores dashes and capitals and wants exactly 20 letters and digits, so the button waits for that.
  const spareReady = spare.replace(/[^a-z0-9]/gi, '').length === 20
  const useSpare = again.run(async () => {
    try {
      await call('POST', '/auth/mfa/recovery', { code: spare.trim() })
    } catch (e) {
      setSpare('')
      // The server answers with the same code for a wrong sign-in code, but the advice differs.
      throw e instanceof ApiError && e.code === 'MFA_INVALID' ? new ApiError('RECOVERY_INVALID', e.status) : e
    }
    // The server has now removed the old phone, so the next screen is the setup of a new one.
    await onDone()
  })
  if (lost) {
    return (
      <form onSubmit={useSpare}>
        <h1>Use a recovery code</h1>
        <p className="lead">Type one of the recovery codes you saved. Each code works once. Afterwards you set up your
          sign-in code on a new phone. No codes left? Ask your administrator for help.</p>
        <label className="lb" htmlFor="spare">Recovery code</label>
        <input id="spare" className="field mono" autoComplete="off" autoCapitalize="characters" spellCheck={false}
          maxLength={64} autoFocus value={spare} onChange={(e) => setSpare(e.target.value)}
          aria-describedby="spare-error" />
        <Problem text={again.error} id="spare-error" />
        <button className="btn pri" disabled={again.busy || !spareReady}>Continue</button>
        <button type="button" className="link" onClick={() => setLost(false)}>Back to the 6-digit code</button>
      </form>
    )
  }
  return (
    <form onSubmit={submit}>
      <h1>Your sign-in code</h1>
      <p className="lead">Open your authenticator app and type the 6 digits for NEXUS.</p>
      <CodeInput label="Code" value={code} onChange={setCode} describedBy="code-error" autoFocus />
      <Problem text={error} id="code-error" />
      <button className="btn pri" disabled={busy || code.length !== 6}>Continue</button>
      <button type="button" className="link" onClick={() => setLost(true)}>Lost your phone? Use a recovery code</button>
    </form>
  )
}

function Enroll({ onDone }: { onDone: () => Promise<void> }) {
  const [setup, setSetup] = useState<{ secret: string; otpauth_uri: string } | null>(null)
  const [code, setCode] = useState('')
  const [recovery, setRecovery] = useState<string[]>([])
  const [kept, setKept] = useState(false)
  const { busy, error, run } = useSubmit()
  const begin = run(async () => setSetup(await call('POST', '/auth/mfa/enroll/begin')))
  const confirm = run(async () => {
    const r = await call<{ recovery_codes: string[] }>('POST', '/auth/mfa/enroll/confirm', { code })
    setRecovery(r.recovery_codes)
  })
  if (recovery.length) {
    return (
      <div>
        <h1>Keep these recovery codes</h1>
        <p className="lead">If you lose your phone, each one signs you in once. They are shown only now.</p>
        <ul className="recovery mono">{recovery.map((c) => <li key={c}>{c}</li>)}</ul>
        <label className="tick"><input type="checkbox" checked={kept} onChange={(e) => setKept(e.target.checked)} />
          I have saved them somewhere safe</label>
        <button type="button" className="btn pri" disabled={!kept} onClick={() => void onDone()}>Open NEXUS</button>
      </div>
    )
  }
  if (!setup) {
    return (
      <div>
        <h1>Set up your sign-in code</h1>
        <p className="lead">Your role can read or change important things, so a password alone is not enough. You need a
          free authenticator app on your phone, for example Google Authenticator or Aegis.</p>
        <Problem text={error} />
        <button type="button" className="btn pri" disabled={busy} onClick={() => void begin()}>Start</button>
      </div>
    )
  }
  return (
    <form onSubmit={confirm}>
      <h1>Scan this with the app</h1>
      <QrCode text={setup.otpauth_uri} />
      <details><summary>I cannot scan it</summary>
        <p className="lead">Type this key into the app and choose “time-based”.</p>
        <p className="mono key">{setup.secret.match(/.{1,4}/g)?.join(' ')}</p>
      </details>
      <CodeInput label="Then type the 6 digits it shows" value={code} onChange={setCode} describedBy="enroll-error" />
      <Problem text={error} id="enroll-error" />
      <button className="btn pri" disabled={busy || code.length !== 6}>Confirm</button>
    </form>
  )
}
