// Pieces that the Operations and Approvals portals share.
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { call, explain } from './api'
import {
  environment, EVENT_NAMES, left, person, risk, SERVICE_STATE, STATE_NAMES, time, when,
} from './format'
import { mayAskAgain } from './hooks'
import type { Approval, Detail, Incident } from './types'
import { CodeInput, Modal, Pill, Problem, riskTone } from './ui'

/** An open incident asks only for the small state answer while something is waiting or running. Opening the full one is
 *  recorded in the audit log (runbook text is read), so it is loaded again only when the state has changed. */
export function useFollow(detail: Detail | null, reload: () => Promise<void>) {
  const id = detail?.incident_id
  const state = detail?.state
  const latest = useRef(reload)
  latest.current = reload
  useEffect(() => {
    if (!id || (state !== 'AWAITING_APPROVAL' && state !== 'EXECUTING')) return
    const timer = setInterval(async () => {
      if (!mayAskAgain()) return
      try {
        const now = await call<{ state: string }>('GET', `/incidents/${id}`)
        if (now.state !== state) await latest.current()
      } catch { /* the next try, or the next click, tells the person */ }
    }, 3000)
    return () => clearInterval(timer)
  }, [id, state])
}

const BAR: Record<string, string> = { HIGH: 'b-red', CRITICAL: 'b-red', MEDIUM: 'b-amb' }

export function Strips({ items, open, onOpen, now, empty }: {
  items: Incident[]; open: string | null; onOpen: (id: string) => void; now: number; empty: string
}) {
  const [all, setAll] = useState(false)
  if (!items.length) return <div className="panel"><p className="sub">{empty}</p></div>
  const first = items.slice(0, 3)
  const chosen = items.find((i) => i.incident_id === open)
  if (chosen && !first.includes(chosen)) first[2] = chosen
  return (
    <>
      <div className="strips">
        {(all ? items : first).map((i) => {
          const end = i.state === 'AWAITING_APPROVAL' && i.expires_at ? new Date(i.expires_at).getTime() : null
          const start = i.requested_at ? new Date(i.requested_at).getTime() : 0
          const share = end ? Math.max(0, Math.min(1, (end - now) / (end - start))) : 0
          return (
            <button type="button" key={i.incident_id} onClick={() => onOpen(i.incident_id)}
              className={`strip ${BAR[i.risk ?? ''] ?? 'b-gry'} ${i.incident_id === open ? 'sel' : ''}`}
              aria-current={i.incident_id === open ? 'true' : undefined}>
              <span className="n"><b>{i.service ?? i.title}</b>
                <small>{i.service ? i.title : `Reported by ${person(i.reporter)}`}</small></span>
              {i.risk && <Pill tone={riskTone(i.risk)}>{risk(i.risk)}</Pill>}
              <span className="tl">{end ? left(i.expires_at!, now) : STATE_NAMES[i.state]}
                {end && <span className="bar"><i style={{ width: `${share * 100}%` }} /></span>}
              </span>
            </button>
          )
        })}
      </div>
      {items.length > 3 && <button type="button" className="link more" onClick={() => setAll(!all)}>
        {all ? 'Show fewer' : `Show all ${items.length}`}</button>}
    </>
  )
}

/** What really happened, with real times from the audit record. No numbers that nobody measured. */
export function WhatHappened({ d }: { d: Detail }) {
  const now = d.state === 'VERIFIED' ? 'RUNNING' : d.observed_state
  return (
    <section className="panel past" aria-labelledby="past">
      <h2 id="past">What happened</h2>
      <blockquote className="said">
        <b>{d.title}</b>
        {d.description && <span className="text">{d.description}</span>}
        <small>{person(d.reporter)}, {when(d.created_at)}. Their words, not checked.</small>
      </blockquote>
      <ol className="events">
        {d.timeline.map((e, n) => (
          <li key={n}><time className="mono" dateTime={e.at}>{time(e.at)}</time><span>{EVENT_NAMES[e.code] ?? e.code}</span></li>
        ))}
      </ol>
      {now && (
        <p className={`big ${now === 'RUNNING' ? 'good' : now === 'UNKNOWN' ? '' : 'bad'}`}>{SERVICE_STATE[now]}
          <small>{d.service}, {environment(d.environment).toLowerCase()}, at the last check (simulated)</small></p>
      )}
    </section>
  )
}

export function DarkBar({ lead, items }: { lead: ReactNode; items: [string, ReactNode][] }) {
  const [open, setOpen] = useState<number | null>(null)
  return (
    <section className="dark detail" aria-label="Details">
      <div className="row"><div className="lead">{lead}</div>
        {items.map(([name], n) => (
          <button type="button" key={n} className="tb" aria-expanded={open === n} aria-controls="detail-body"
            onClick={() => setOpen(open === n ? null : n)}>{name}</button>
        ))}
      </div>
      <div id="detail-body">{open !== null && items[open] && <div className="body">{items[open][1]}</div>}</div>
    </section>
  )
}

export function Sources({ d }: { d: Detail }) {
  if (!d.sources?.length) return <p className="m">No runbook was found for this.</p>
  return (
    <ul className="sources">
      {d.sources.map((s, n) => (
        <li key={s.id}>{s.title
          ? <><b><span className="ref">{n + 1}</span> {s.title}</b><blockquote className="text">{s.text}</blockquote></>
          : <span className="m"><span className="ref">{n + 1}</span> A runbook of another department. You may not read it.</span>}
        </li>
      ))}
    </ul>
  )
}

export const actionLine = (a: Approval) =>
  `${a.action.tool} · ${a.action.args.service ?? ''} · ${environment(a.action.environment).toLowerCase()}`

const grouped = (hash: string) => hash.slice(0, 32).toUpperCase().match(/.{8}/g)!.join(' ')

/** The exact action, then the code. The code is checked first; only then is the decision sent, with the hash of what is
 *  on this screen, so a changed action is refused by the server. */
export function DecideModal({ d, approve, onClose, onDone }: {
  d: Detail; approve: boolean; onClose: () => void; onDone: () => Promise<void>
}) {
  const a = d.approval!
  const [read, setRead] = useState(false)
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const name = a.action.args.service ?? a.action.tool
  const send = async () => {
    if (busy) return
    setBusy(true)
    setError('')
    try {
      await call('POST', '/auth/mfa/verify', { code })
      await call('POST', `/incidents/${d.incident_id}/decision`, { approve, action_hash: a.action_hash })
    } catch (e) {
      setCode('')
      setError(explain(e))
      setBusy(false)
      return
    }
    await onDone()
    onClose()
  }
  return (
    <Modal title={approve ? `Approve: restart ${name}` : `Reject: restart ${name}`} onClose={onClose} busy={busy}>
      <form onSubmit={(e) => { e.preventDefault(); void send() }}>
        <p className="sub">{approve
          ? `It runs once, right away, in ${environment(a.action.environment).toLowerCase()}.`
          : `Nothing will run. ${person(a.requested_by)} will see that it was rejected.`}</p>
        <div className="box"><div className="mono">{actionLine(a)}</div>
          <div className="m small">Locked as <span className="mono">{grouped(a.action_hash)}</span></div></div>
        {approve && <label className="chk"><input type="checkbox" checked={read} onChange={(e) => setRead(e.target.checked)} />
          <span>I have read the exact action, and I know that a restart does not fix the cause</span></label>}
        <CodeInput label="Your sign-in code" value={code} onChange={setCode} describedBy="decide-error" autoFocus={!approve} />
        <Problem text={error} id="decide-error" />
        <div className="mbtns">
          <button type="button" className="btn quiet" onClick={onClose} disabled={busy}>Go back</button>
          <button className={`btn ${approve ? 'pri' : 'dang'}`} disabled={busy || code.length !== 6 || (approve && !read)}>
            {busy ? 'Sending…' : approve ? 'Approve restart' : 'Reject'}</button>
        </div>
      </form>
    </Modal>
  )
}

/** Four steps with their real times. The step where it stopped is marked. */
export function Track({ d }: { d: Detail }) {
  const at = (code: string) => time(d.timeline.find((e) => e.code === code)?.at)
  const s = d.state
  const a = d.approval
  const step = s === 'AWAITING_APPROVAL' || s === 'REJECTED' || s === 'EXPIRED' ? 1
    : s === 'EXECUTING' || s === 'FAILED' || s === 'UNKNOWN' ? 2 : s === 'VERIFIED' ? 4 : 0
  const bad = ['REJECTED', 'EXPIRED', 'FAILED', 'UNKNOWN', 'STOPPED'].includes(s)
  const steps: [string, string][] = [
    ['Proposed', a ? `${time(a.requested_at)}, ${person(a.requested_by)}` : 'Ready to send'],
    ['Approved', s === 'REJECTED' ? `${person(a?.decided_by)} said no` : s === 'EXPIRED' ? 'No answer in time'
      : a?.decided_at ? `${time(a.decided_at)}, ${person(a.decided_by)}` : a ? 'Waiting' : 'Not asked yet'],
    ['Restart runs', s === 'FAILED' ? 'It did not work' : s === 'UNKNOWN' ? 'Result unknown' : at('EXECUTION_STARTED')],
    ['Checked', s === 'VERIFIED' ? `${at('WORKFLOW_VERIFIED')}, healthy` : ''],
  ]
  return (
    <ol className="track">
      {steps.map(([name, sub], n) => {
        const kind = n < step ? 'done' : n === step ? (bad ? 'bad' : 'now') : 'todo'
        return (
          <li key={name} className={kind} aria-current={kind === 'now' ? 'step' : undefined}>
            <i aria-hidden="true">{kind === 'done' ? '✓' : kind === 'bad' ? '×' : ''}</i><b>{name}</b><span>{sub}</span>
          </li>
        )
      })}
    </ol>
  )
}
