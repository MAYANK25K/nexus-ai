// What the portals have in common: the list on the left, the line that shows who has the problem now, the facts
// next to it and the approve or reject step.
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { call, explain } from './api'
import { environment, EVENT_NAMES, left, person, risk, SERVICE_STATE, STATE_NAMES, time, when } from './format'
import { mayAskAgain, useOneAtATime } from './hooks'
import type { Approval, Detail, Incident, State } from './types'
import { CodeInput, Modal, Pill, Problem, riskTone } from './ui'

/** While an incident waits for an answer or is running, ask only for its small state answer every 3 seconds. Loading
 *  the full incident is written to the audit log (the runbook text is read), so that happens only on a change. */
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

// The list
export interface Group { name: string; items: Incident[]; turn?: boolean; empty?: string }

const TONE: Partial<Record<State, 'red' | 'amb' | 'grn' | 'blue'>> = {
  VERIFIED: 'grn', EXECUTING: 'blue', AWAITING_APPROVAL: 'amb', FAILED: 'red', UNKNOWN: 'red', REJECTED: 'red',
  EXPIRED: 'red', STOPPED: 'red',
}

/** The list on the left of every portal. The groups come in the order in which they need the person. */
export function Inbox({ title, groups, open, onOpen, now, name, status, top }: {
  title: string; groups: Group[]; open: string | null; onOpen: (id: string) => void; now: number
  name: (i: Incident) => [string, string]; status?: (i: Incident) => string; top?: ReactNode
}) {
  return (
    <nav className="inbox" aria-label={title}>
      <h2>{title}</h2>
      {top}
      {groups.map((g) => (g.items.length > 0 || g.empty) && (
        <Section key={g.name} g={g} open={open} onOpen={onOpen} now={now} name={name} status={status} />))}
    </nav>
  )
}

const FEW = 8

function Section({ g, open, onOpen, now, name, status }: {
  g: Group; open: string | null; onOpen: (id: string) => void; now: number
  name: (i: Incident) => [string, string]; status?: (i: Incident) => string
}) {
  const [all, setAll] = useState(false)
  // The open incident stays in the list even when it is old and would be cut off.
  const shown = all ? g.items : g.items.filter((i, n) => n < FEW || i.incident_id === open)
  return (
    <section>
      <h3>{g.name}{g.items.length > 0 && <span className={g.turn ? 'count turn' : 'count'}>{g.items.length}</span>}</h3>
      {!g.items.length && <p className="sub">{g.empty}</p>}
      <ul>{shown.map((i) => {
        const [first, second] = name(i)
        const waiting = i.state === 'AWAITING_APPROVAL' && i.expires_at
        return (
          <li key={i.incident_id}>
            <button type="button" className="row" onClick={() => onOpen(i.incident_id)}
              aria-current={i.incident_id === open ? 'true' : undefined}>
              <b>{first}</b><span className="second">{second}</span>
              <span className="meta"><Pill tone={TONE[i.state] ?? 'gry'}>{status ? status(i) : STATE_NAMES[i.state]}</Pill>
                <span>{waiting ? `${left(i.expires_at!, now)}${new Date(i.expires_at!).getTime() > now ? ' left' : ''}` : when(i.updated_at, now)}</span></span>
            </button>
          </li>
        )
      })}</ul>
      {g.items.length > FEW && <button type="button" className="link" onClick={() => setAll(!all)}>
        {all ? 'Show fewer' : `Show all ${g.items.length}`}</button>}
    </section>
  )
}

export function Back({ onBack }: { onBack: () => void }) {
  return <button type="button" className="link back" onClick={onBack}>← Back to the list</button>
}

// The line
export interface Stop { name: string; sub: string; kind: 'done' | 'now' | 'bad' | 'todo' }

// The colour and the tick or cross on a stop are only for the eyes, so a screen reader gets the same news as words.
const SPOKEN: Record<Stop['kind'], string> = { done: 'Done. ', bad: 'Stopped here. ', now: '', todo: 'Not reached yet. ' }

/** One problem passes from hand to hand. The yellow stop is where it is right now. */
export function Line({ stops, label }: { stops: Stop[]; label: string }) {
  return (
    <ol className="line" aria-label={label}>
      {stops.map((s) => (
        <li key={s.name} className={s.kind} aria-current={s.kind === 'now' ? 'step' : undefined}>
          <i aria-hidden="true">{s.kind === 'done' ? '✓' : s.kind === 'bad' ? '×' : ''}</i>
          {SPOKEN[s.kind] && <span className="sr">{SPOKEN[s.kind]}</span>}
          <b>{s.name}</b><span>{s.sub}</span>
        </li>
      ))}
    </ol>
  )
}

/** For each state: which stop on the line has the problem, and whether it ended there. Stops count from 0. */
const AT: Record<State, [number, boolean]> = {
  REPORTED: [1, false], ROUTED: [1, false], STOPPED: [1, true], INVESTIGATED: [2, false], AWAITING_APPROVAL: [2, false],
  REJECTED: [2, true], EXPIRED: [2, true], EXECUTING: [3, false], UNKNOWN: [3, true], FAILED: [4, true], VERIFIED: [5, false],
}

export function Handoff({ d, now }: { d: Detail; now: number }) {
  const at = (code: string) => time(d.timeline.find((e) => e.code === code)?.at)
  const a = d.approval
  const s = d.state
  const [here, bad] = AT[s]
  const ended = !!d.recommendation && d.recommendation !== 'RESTART' // it was checked and there is nothing to approve
  const names: [string, string][] = [
    ['Report', `${person(d.reporter)}, ${when(d.created_at, now)}`],
    ['Check', here > 1 ? `NEXUS, ${at('WORKFLOW_INVESTIGATED')}` : bad ? 'Stopped by a limit' : 'IT chooses the service'],
    ['Approval', a?.decided_at ? `${person(a.decided_by)} said ${s === 'REJECTED' ? 'no' : 'yes'}, ${time(a.decided_at)}`
      : s === 'EXPIRED' ? 'Nobody answered in time'
      : a ? (new Date(a.expires_at).getTime() <= now ? 'Time to answer ran out' : `${left(a.expires_at, now)} left to answer`)
      : 'Not asked yet'],
    ['Restart', s === 'UNKNOWN' ? 'No clear answer' : here === 3 ? 'Running now' : here > 3 ? `NEXUS, ${at('EXECUTION_STARTED')}` : 'Once, by NEXUS'],
    ['Healthy', s === 'FAILED' ? 'It is not healthy' : here > 4 ? `NEXUS, ${at('WORKFLOW_VERIFIED')}` : 'Checked again'],
  ]
  const stops = (ended ? names.slice(0, 2) : names).map(([name, sub], n): Stop =>
    ({ name, sub, kind: n < here ? 'done' : n === here ? (bad ? 'bad' : 'now') : 'todo' }))
  return <Line stops={stops} label="Where it is now" />
}

// Facts and evidence
export const observed = (d: Detail) => (SERVICE_STATE[d.observed_state ?? 'UNKNOWN'] ?? 'in an unknown state').toLowerCase()

/** The side column. What people said and what was measured are kept apart. Nothing unmeasured is shown as a number. */
export function Facts({ d }: { d: Detail }) {
  const state = d.state === 'VERIFIED' ? 'RUNNING' : d.observed_state
  return (
    <aside className="facts" aria-label="Facts">
      <h2>The report</h2>
      <blockquote>
        <b>{d.title}</b>
        {d.description && <span className="text">{d.description}</span>}
        <small>{person(d.reporter)}, {when(d.created_at)}. Their words, not checked.</small>
      </blockquote>
      {d.service && <>
        <h2>The service</h2>
        <dl>
          <dt>Name</dt><dd>{d.service}</dd>
          <dt>Where</dt><dd>{environment(d.environment)}</dd>
          {state && <><dt>Last check</dt><dd><Pill tone={state === 'RUNNING' ? 'grn' : state === 'UNKNOWN' ? 'gry' : 'red'}>{SERVICE_STATE[state]}</Pill></dd></>}
          {d.approval && <><dt>Risk</dt><dd><Pill tone={riskTone(d.approval.risk)}>{risk(d.approval.risk)}</Pill></dd></>}
        </dl></>}
    </aside>
  )
}

/** A section that stays closed until someone opens it, or opens by itself when it holds a warning. */
export function Fold({ title, open, children }: { title: string; open?: boolean; children: ReactNode }) {
  return <details className="fold" open={open}><summary>{title}</summary><div>{children}</div></details>
}

export function History({ d }: { d: Detail }) {
  return (
    <Fold title="Full history">
      <ol className="events">{d.timeline.map((e, n) => (
        <li key={n}><time dateTime={e.at}>{when(e.at)}</time><span>{EVENT_NAMES[e.code] ?? e.code}</span></li>))}</ol>
    </Fold>
  )
}

export function Sources({ d }: { d: Detail }) {
  if (!d.sources?.length) return <p>No runbook was found for this.</p>
  return (
    <ul className="sources">
      {d.sources.map((s) => (
        <li key={s.id}>{s.title ? <><b>{s.title}</b><blockquote className="text">{s.text}</blockquote></>
          : <span className="sub">A runbook of another department. You may not read it.</span>}</li>
      ))}
    </ul>
  )
}

export const actionLine = (a: Approval) =>
  `${a.action.tool} · ${a.action.args.service ?? ''} · ${environment(a.action.environment).toLowerCase()}`

// The first half of the hash in groups of 8, so a person can compare it by eye.
const grouped = (hash: string) => hash.slice(0, 32).toUpperCase().match(/.{8}/g)!.join(' ')

// Deciding
const BLOCKED: Record<string, string> = {
  FORBIDDEN: 'Another role decides this one.',
  SELF_APPROVAL: 'You asked for this, so another person must decide.',
  EXPIRED: 'This request has expired. Nothing ran.',
  NOT_PENDING: 'This was already decided.',
}

/** The question, what each answer leads to, and the two buttons. */
export function Decision({ d, now, onDecide }: {
  d: Detail; now: number; onDecide: (kind: 'approve' | 'reject') => void
}) {
  const a = d.approval!
  const late = new Date(a.expires_at).getTime() <= now
  const blocked = a.blocked_by ?? (late ? 'EXPIRED' : null)
  return (
    <section className={`card ${blocked ? '' : 'turn'}`} aria-labelledby="decide">
      <h2 id="decide">{blocked ? 'You cannot decide this one' : 'Your answer is needed'}</h2>
      {blocked && <p>{BLOCKED[blocked] ?? blocked}</p>}
      <dl className="answers">
        <dt>If you approve</dt><dd>It restarts once, right away. NEXUS then checks that it is healthy.</dd>
        <dt>If you reject</dt><dd>Nothing runs. {person(a.requested_by)} sees your answer.</dd>
        <dt>If nobody answers</dt><dd>{late ? `The request expired at ${time(a.expires_at)}. Nothing ran.`
          : `The request expires at ${time(a.expires_at)}, in ${left(a.expires_at, now)}. Nothing runs.`}</dd>
      </dl>
      <div className="buttons">
        <button type="button" className="btn pri" disabled={!!blocked} onClick={() => onDecide('approve')}>Approve restart</button>
        <button type="button" className="btn dang" disabled={!!blocked} onClick={() => onDecide('reject')}>Reject</button>
      </div>
      {!blocked && <p className="sub">You confirm with your sign-in code on the next step.</p>}
    </section>
  )
}

/** Shows the exact action and asks for the sign-in code. The code is checked first, and only then is the decision sent
 *  together with the hash of the action on this screen, so the server refuses it if the action has changed since. */
export function DecideModal({ d, approve, onClose, onDone }: {
  d: Detail; approve: boolean; onClose: () => void; onDone: () => Promise<void>
}) {
  const a = d.approval!
  const [read, setRead] = useState(false)
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const name = a.action.args.service ?? a.action.tool
  const once = useOneAtATime()
  const send = () => once(async () => {
    setBusy(true)
    setError('')
    try {
      // A used code cannot be used again, so after any failure the field is emptied and a new code is needed.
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
  })
  return (
    <Modal title={approve ? `Approve: restart ${name}` : `Reject: restart ${name}`} onClose={onClose} busy={busy}>
      <form onSubmit={(e) => { e.preventDefault(); void send() }}>
        <p>{approve
          ? `It runs once, right away, in ${environment(a.action.environment).toLowerCase()}.`
          : `Nothing will run. ${person(a.requested_by)} will see that it was rejected.`}</p>
        <div className="exact"><b className="mono">{actionLine(a)}</b>
          <small>Locked as <span className="mono">{grouped(a.action_hash)}</span></small></div>
        {approve && <label className="tick"><input type="checkbox" checked={read} onChange={(e) => setRead(e.target.checked)} />
          <span>I have read the exact action, and I know that a restart does not fix the cause</span></label>}
        <CodeInput label="Your sign-in code" value={code} onChange={setCode} describedBy="decide-error" autoFocus={!approve} />
        <Problem text={error} id="decide-error" />
        <div className="buttons">
          <button className={`btn ${approve ? 'pri' : 'dang'}`} disabled={busy || code.length !== 6 || (approve && !read)}>
            {busy ? 'Sending…' : approve ? 'Approve restart' : 'Reject'}</button>
          <button type="button" className="btn" onClick={onClose} disabled={busy}>Go back</button>
        </div>
      </form>
    </Modal>
  )
}

/** The result of a request in a few plain words, the same for everyone who may see it. */
export function Outcome({ d }: { d: Detail }) {
  const a = d.approval
  const text: Partial<Record<State, ['grn' | 'amb' | 'red' | 'blue', string, string]>> = {
    EXECUTING: ['blue', 'Approved. The restart is running.', 'This page follows it by itself.'],
    VERIFIED: ['grn', 'Fixed for now', `${d.service} restarted once and was healthy afterwards. The cause is still open, so someone should look for it.`],
    FAILED: ['red', 'The restart did not work', `${d.service} is not healthy. Do not restart it again. Follow the runbook from here.`],
    UNKNOWN: ['red', 'We do not know if the restart happened', 'There was no clear answer, so it is never repeated by itself. Check the service by hand.'],
    REJECTED: ['amb', `${person(a?.decided_by)} said no`, 'Nothing ran. Handle this one by hand.'],
    EXPIRED: ['amb', 'The request expired', 'Nobody answered in time, and nothing ran. Handle this one by hand.'],
  }
  const found = text[d.state]
  if (!found) return null
  const [tone, head, body] = found
  return <section className={`card t-${tone}`} aria-live="polite"><h2>{head}</h2><p>{body}</p></section>
}
