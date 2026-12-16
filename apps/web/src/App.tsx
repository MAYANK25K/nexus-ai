import { lazy, Suspense, useCallback, useEffect, useRef, useState, type ComponentType } from 'react'
import { ApiError, call, explain, forgetSession, whenSignedOut } from './api'
import { SignIn } from './SignIn'
import type { Me, Role } from './types'
import { Loading, Top } from './ui'

// One portal per role, each in its own file, so a person only downloads their own. That saves loading time and
// nothing more: the server checks the role again on every request.
const PORTALS: Record<Role, [string, ComponentType<{ me: Me }>]> = {
  EMPLOYEE: ['Help', lazy(() => import('./portals/Help'))],
  IT_OPERATOR: ['Operations', lazy(() => import('./portals/Operations'))],
  MANAGER: ['Approvals', lazy(() => import('./portals/Approvals'))],
  ORG_ADMIN: ['Admin', lazy(() => import('./portals/Admin'))],
  AUDITOR: ['Audit', lazy(() => import('./portals/Audit'))],
}

export function App() {
  const [me, setMe] = useState<Me | null>(null)
  const [ready, setReady] = useState(false)
  const [error, setError] = useState('')
  // True when a session that was in use has ended, as opposed to a visit without any session.
  const [ended, setEnded] = useState(false)
  const signedIn = useRef(false)

  const load = useCallback(async () => {
    try {
      setMe(await call<Me>('GET', '/me'))
      setError('')
      setEnded(false)
    } catch (e) {
      setMe(null)
      setError(e instanceof ApiError && e.code === 'SESSION_INVALID' ? '' : explain(e))
    }
    setReady(true)
  }, [])

  useEffect(() => {
    whenSignedOut(() => {
      if (signedIn.current) setEnded(true)
      setMe(null)
    })
    void load()
  }, [load])
  useEffect(() => { signedIn.current = me !== null }, [me])

  const signOut = async () => {
    try {
      await call('POST', '/auth/logout')
    } catch (e) {
      if (!(e instanceof ApiError && e.code === 'SESSION_INVALID')) return setError(explain(e))
    }
    forgetSession()
    setEnded(false)
    window.history.replaceState(null, '', '/app/')
    setMe(null)
  }

  const name = me ? PORTALS[me.role][0] : 'Sign in'
  useEffect(() => { document.title = `${name} · NEXUS` }, [name])

  if (!ready) return <main className="page"><p className="sub" role="status">Loading…</p></main>
  if (error) return <main className="page"><Loading error={error} retry={load} /></main>
  // Employees need no code to send their own requests. Everyone else must enter a code before the portal opens.
  if (!me || (me.role !== 'EMPLOYEE' && !me.mfa_verified)) return <SignIn me={me} ended={ended} onDone={load} onSignOut={signOut} />
  const Portal = PORTALS[me.role][1]
  return (
    <>
      <Top me={me} onSignOut={signOut} />
      <Suspense fallback={<main className="page"><p className="sub" role="status">Loading…</p></main>}>
        <Portal me={me} />
      </Suspense>
    </>
  )
}
