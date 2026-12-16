import { useEffect, useId, useRef, type ReactNode } from 'react'
import { person, ROLE_NAMES } from './format'
import type { Me } from './types'

export function Top({ me, portal, onSignOut }: { me: Me; portal: string; onSignOut: () => void }) {
  return (
    <header className="top">
      <a className="logo" href="/app/"><i aria-hidden="true">N</i>NEXUS</a>
      <span className="portal">{portal}</span>
      <span className="sp" />
      {me.simulated && me.role !== 'EMPLOYEE' && <span className="sim">Simulated environment</span>}
      <span className="me" title={me.email}>{person(me.email) === ROLE_NAMES[me.role] ? '' : `${person(me.email)}, `}{ROLE_NAMES[me.role]}</span>
      <button type="button" className="link" onClick={onSignOut}>Sign out</button>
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

/** Errors are announced as soon as they appear. The empty element must exist first for screen readers to notice. */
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

/** The browser's own dialog: it keeps the keyboard inside, closes with Escape and gives the focus back. */
export function Modal({ title, onClose, busy, children }: {
  title: string; onClose: () => void; busy?: boolean; children: ReactNode
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const id = useId()
  useEffect(() => {
    const dialog = ref.current
    if (dialog && !dialog.open) dialog.showModal?.()
    return () => dialog?.close?.()
  }, [])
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
    ? <div className="panel"><p role="alert">{error}</p><button type="button" className="btn small" onClick={retry}>Try again</button></div>
    : <p className="sub" role="status">Loading…</p>
}
