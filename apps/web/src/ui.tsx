import { useEffect, useId, useRef, type ReactNode } from 'react'
import { person, ROLE_NAMES } from './format'
import type { Me } from './types'

export function Logo() {
  return <span className="logo"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 12h7" /><circle cx="17" cy="12" r="5" /></svg>NEXUS</span>
}

export function Top({ me, onSignOut }: { me: Me; onSignOut: () => void }) {
  const name = person(me.email)
  const role = ROLE_NAMES[me.role]!
  return (
    <header className="top">
      <a href="/app/" aria-label="NEXUS, start page"><Logo /></a>
      <span className="org">{me.organisation}</span>
      {me.simulated && me.role !== 'EMPLOYEE' && <span className="sim">Practice mode: restarts are simulated</span>}
      <span className="who" title={me.email}><b>{name}</b>{name !== role && role}</span>
      <button type="button" className="out" onClick={onSignOut}>Sign out</button>
    </header>
  )
}

export function Pill({ tone, children }: { tone: 'red' | 'amb' | 'grn' | 'gry' | 'blue'; children: ReactNode }) {
  return <span className={`pill p-${tone}`}>{children}</span>
}

export const riskTone = (value: string | null | undefined) =>
  value === 'HIGH' || value === 'CRITICAL' ? 'red' as const : value === 'MEDIUM' ? 'amb' as const : 'gry' as const

export function Note({ tone, children }: { tone: 'amb' | 'grn' | 'red' | 'blue'; children: ReactNode }) {
  return <div className={`note n-${tone}`}>{children}</div>
}

/** An error message that a screen reader reads out when it appears. The element has to be on the page, empty, before
 *  the text arrives, otherwise screen readers miss it. */
export function Problem({ text, id }: { text: string; id?: string }) {
  return <p className="err" role="alert" id={id}>{text}</p>
}

export function CodeInput({ value, onChange, label, describedBy, autoFocus }: {
  value: string; onChange: (code: string) => void; label: string; describedBy?: string; autoFocus?: boolean
}) {
  const id = useId()
  return (
    <>
      <label className="lb" htmlFor={id}>{label}</label>
      <input id={id} className="code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={value}
        autoFocus={autoFocus} aria-describedby={describedBy} placeholder="••••••"
        onChange={(e) => onChange(e.target.value.replace(/\D/g, ''))} />
    </>
  )
}

/** Uses the browser's own dialog element, which keeps Tab inside, closes on Escape and returns the focus afterwards. */
export function Modal({ title, onClose, busy, children }: {
  title: string; onClose: () => void; busy?: boolean; children: ReactNode
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const id = useId()
  useEffect(() => {
    const dialog = ref.current
    if (dialog && !dialog.open) dialog.showModal?.() // the ?. is only for the test browser, which has no modal dialogs
    return () => dialog?.close?.()
  }, [])
  // Escape and the Go back button do nothing while a request is on its way, so it cannot be half cancelled.
  return (
    <dialog ref={ref} className="modal" aria-labelledby={id}
      onCancel={(e) => { e.preventDefault(); if (!busy) onClose() }}>
      <h2 id={id}>{title}</h2>
      {children}
    </dialog>
  )
}

export function Loading({ error, retry }: { error: string; retry: () => void }) {
  return error
    ? <div className="card"><p role="alert">{error}</p><button type="button" className="btn" onClick={retry}>Try again</button></div>
    : <p className="sub" role="status">Loading…</p>
}
