import { useState } from 'react'
import { environment, left, person, SERVICE_STATE, time, when } from '../format'
import { useLoad, useNow, useOpenIncident } from '../hooks'
import { actionLine, DarkBar, DecideModal, Sources, Strips, Track, useFollow, WhatHappened } from '../incident'
import type { Detail, Incident } from '../types'
import { Loading, Note } from '../ui'

export default function Approvals() {
  const [id, open] = useOpenIncident()
  const now = useNow()
  const list = useLoad<{ incidents: Incident[] }>('/incidents', 10)
  if (!list.data) return <main className="wrap"><Loading error={list.error} retry={list.reload} /></main>
  const all = list.data.incidents
  const queue = all.filter((i) => i.state === 'AWAITING_APPROVAL')
  const shown = id ?? queue[0]?.incident_id ?? null
  // a decided request stays on the screen until another one is opened, so its result can be read
  const strips = queue.some((i) => i.incident_id === shown) ? queue
    : [...all.filter((i) => i.incident_id === shown), ...queue]
  return (
    <main className="wrap">
      <Strips items={strips} open={shown} onOpen={open} now={now} empty="Nothing is waiting for you." />
      {list.error && <Note tone="amb">{list.error}</Note>}
      {shown && <Request key={shown} id={shown} now={now} pin={() => { if (!id) open(shown) }} refresh={list.reload} />}
      {!queue.length && <Decided items={all.filter((i) => i.approval_status && i.incident_id !== shown)} onOpen={open} />}
    </main>
  )
}

function Decided({ items, onOpen }: { items: Incident[]; onOpen: (id: string) => void }) {
  if (!items.length) return null
  return (
    <section className="earlier" aria-labelledby="earlier"><h2 id="earlier">Earlier requests</h2>
      {items.slice(0, 8).map((i) => (
        <button type="button" key={i.incident_id} className="old" onClick={() => onOpen(i.incident_id)}>
          <span><b>Restart {i.service}</b> <span className="sub">{i.title}</span></span>
          <span className="sub">{when(i.updated_at)}</span></button>
      ))}
    </section>
  )
}

function Request({ id, now, pin, refresh }: { id: string; now: number; pin: () => void; refresh: () => Promise<void> }) {
  const { data: d, error, reload } = useLoad<Detail>(`/incidents/${id}/detail`)
  const [ask, setAsk] = useState<'approve' | 'reject' | null>(null)
  const done = async () => { await Promise.all([reload(), refresh()]) }
  useFollow(d, done) // the strip at the top moves together with the page
  if (!d) return <div className="gap"><Loading error={error} retry={reload} /></div>
  const a = d.approval
  if (!a) return <><h1 className="question">{d.title}</h1><p className="sub">There is no request to decide here.</p></>
  const name = a.action.args.service ?? a.action.tool
  const observed = (SERVICE_STATE[d.observed_state ?? 'UNKNOWN'] ?? 'in an unknown state').toLowerCase()
  const decide = (kind: 'approve' | 'reject') => { pin(); setAsk(kind) }
  const waiting = d.state === 'AWAITING_APPROVAL'
  const checks: [string, boolean][] = [
    [`Asked by ${person(a.requested_by)}, not by you`, a.blocked_by !== 'SELF_APPROVAL'],
    ['The action is locked: if one detail changes, your approval is refused', a.action_hash.length === 64],
    [`${name} was checked before a restart was proposed`, !!d.observed_state],
    ['An approved runbook supports it', !!d.sources?.length],
    ['The request was in time', waiting ? new Date(a.expires_at).getTime() > now : d.state !== 'EXPIRED'],
  ]
  const passed = checks.filter(([, ok]) => ok).length
  return (
    <>
      <h1 className="question">Restart {name}{waiting ? '?' : ''}</h1>
      <p className="sub">{person(a.requested_by)} asked at {when(a.requested_at)}. {name} in{' '}
        {environment(d.environment).toLowerCase()} was {observed} when it was checked.</p>
      <div className="decide">
        <WhatHappened d={d} />
        {waiting
          ? <Futures d={d} now={now} onApprove={() => decide('approve')} onReject={() => decide('reject')} />
          : <Result d={d} />}
      </div>
      {waiting && <Note tone="amb"><b>A restart brings the service back, not the cause.</b> Nobody has found the cause yet, so
        someone should look for it afterwards.</Note>}
      <DarkBar lead={<><span className="m">Exact action</span><span className="mono">{actionLine(a)}</span></>} items={[
        ['Why we think so', <Sources d={d} />],
        ['What we do not know', <ul className="plain">
          <li>Why {name} was {observed}. The check reads the state, not the cause.</li>
          <li>How many people are affected. Nobody has measured it.</li>
          <li>Whether it stays healthy. It is checked once, right after the restart.</li></ul>],
        [`${passed} of ${checks.length} checks passed`, <ul className="ck">
          {checks.map(([text, ok]) => <li key={text} className={ok ? '' : 'no'}>{text}{ok ? '' : ': no'}</li>)}</ul>],
      ]} />
      {ask && <DecideModal d={d} approve={ask === 'approve'} onClose={() => setAsk(null)} onDone={done} />}
    </>
  )
}

const BLOCKED: Record<string, string> = {
  FORBIDDEN: 'Another role decides this one.',
  SELF_APPROVAL: 'You asked for this, so another person must decide.',
  EXPIRED: 'This request has expired. Nothing ran.',
  NOT_PENDING: 'This was already decided.',
}

/** Three futures on one time axis, each with its button beside it. Dashed lines are goals, never predictions. */
function Futures({ d, now, onApprove, onReject }: {
  d: Detail; now: number; onApprove: () => void; onReject: () => void
}) {
  const a = d.approval!
  const end = new Date(a.expires_at).getTime()
  const blocked = a.blocked_by ?? (end <= now ? 'EXPIRED' : null)
  const still = `Still ${(SERVICE_STATE[d.observed_state ?? 'UNKNOWN'] ?? '').toLowerCase()}`
  return (
    <section className="futures" aria-label="What each choice leads to">
      <div className="axis"><b>Now {time(new Date(now).toISOString())}</b>
        {end - now > 8 * 60000 && <span className="mid">{time(new Date((now + end) / 2).toISOString())}</span>}
        <b className="exp">Expires {time(a.expires_at)}</b></div>
      <div className="lane">
        <div className="future"><h3>Approve now</h3><p>It restarts once, then it is checked</p>
          <svg viewBox="0 0 500 34" preserveAspectRatio="none" aria-hidden="true"><path className="goal" d="M0 6H30L46 28H125" /></svg>
          <span className="tag g at-goal">◆ Goal: running and healthy</span></div>
        <div className="act"><button type="button" className="btn pri" disabled={!!blocked} onClick={onApprove}>Approve restart</button>
          <p className="cap">Needs your sign-in code</p></div>
      </div>
      <div className="lane">
        <div className="future"><h3>Reject</h3><p>Nothing runs. {person(a.requested_by)} sees your answer</p>
          <svg viewBox="0 0 500 34" preserveAspectRatio="none" aria-hidden="true"><path className="same" d="M0 6H500" /></svg>
          <span className="tag">{still} until someone acts</span></div>
        <div className="act"><button type="button" className="btn dang" disabled={!!blocked} onClick={onReject}>Reject</button></div>
      </div>
      <div className="lane">
        <div className="future off"><h3>Do nothing</h3><p>Nothing runs. The request expires</p>
          <svg viewBox="0 0 500 34" preserveAspectRatio="none" aria-hidden="true"><path className="same" d="M0 6H410" /></svg>
          <span className="cross" aria-hidden="true">×</span>
          <span className="tag">{still}</span></div>
        <div className="act"><p className="cap">{end > now ? `It stays in your list for ${left(a.expires_at, now)}` : 'The time is over'}</p></div>
      </div>
      {blocked && <Note tone="blue">{BLOCKED[blocked] ?? blocked}</Note>}
    </section>
  )
}

function Result({ d }: { d: Detail }) {
  const a = d.approval!
  const text: Record<string, ['grn' | 'amb' | 'red' | 'blue', string, string]> = {
    EXECUTING: ['blue', 'Approved. The restart is running.', 'This page follows it by itself.'],
    VERIFIED: ['grn', 'Goal met: running and healthy', 'It restarted once, and the check afterwards was good. The cause is still open.'],
    FAILED: ['red', 'The restart did not work', 'The service is not healthy. It will not be tried again by itself.'],
    UNKNOWN: ['amb', 'We do not know if the restart happened', 'There was no clear answer, so it is never repeated by itself. Someone must look.'],
    REJECTED: ['amb', `${person(a.decided_by)} said no`, 'Nothing ran.'],
    EXPIRED: ['amb', 'The request expired', 'Nobody answered in time, and nothing ran.'],
  }
  const [tone, head, body] = text[d.state] ?? ['amb', d.state, '']
  return (
    <section className="panel" aria-live="polite">
      <div className="sub">Where this stands</div>
      <h2 className="verdict">{head}</h2>
      <Note tone={tone}>{body}</Note>
      <Track d={d} />
    </section>
  )
}
