import { useState, type ReactNode } from 'react'
import { call, explain } from '../api'
import { environment, left, person, SERVICE_STATE, when } from '../format'
import { useLoad, useNow, useOpenIncident } from '../hooks'
import { actionLine, DarkBar, DecideModal, Sources, Strips, Track, useFollow, WhatHappened } from '../incident'
import type { Detail, Incident } from '../types'
import { Loading, Note, Problem } from '../ui'

const ORDER = ['INVESTIGATED', 'REPORTED', 'ROUTED', 'UNKNOWN', 'FAILED', 'AWAITING_APPROVAL', 'EXECUTING', 'REJECTED',
  'EXPIRED', 'STOPPED', 'VERIFIED']

export default function Operations() {
  const [id, open] = useOpenIncident()
  const now = useNow()
  const list = useLoad<{ incidents: Incident[] }>('/incidents', 10)
  if (!list.data) return <main className="wrap"><Loading error={list.error} retry={list.reload} /></main>
  // what needs this person first; newest first inside each group
  const items = [...list.data.incidents].sort((a, b) =>
    ORDER.indexOf(a.state) - ORDER.indexOf(b.state) || b.created_at.localeCompare(a.created_at))
  const shown = id ?? items[0]?.incident_id ?? null
  return (
    <main className="wrap">
      <Strips items={items} open={shown} onOpen={open} now={now} empty="No incidents. New reports appear here by themselves." />
      {list.error && <Note tone="amb">{list.error}</Note>}
      {shown && <Case key={shown} id={shown} now={now} pin={() => { if (!id) open(shown) }} refresh={list.reload} />}
    </main>
  )
}

const observed = (d: Detail) => (SERVICE_STATE[d.observed_state ?? 'UNKNOWN'] ?? 'in an unknown state').toLowerCase()

function Case({ id, now, pin, refresh }: { id: string; now: number; pin: () => void; refresh: () => Promise<void> }) {
  const { data: d, error, reload } = useLoad<Detail>(`/incidents/${id}/detail`)
  const [ask, setAsk] = useState<'approve' | 'reject' | null>(null)
  useFollow(d, async () => { await Promise.all([reload(), refresh()]) })
  if (!d) return <div className="gap"><Loading error={error} retry={reload} /></div>
  const changed = async () => { pin(); await Promise.all([reload(), refresh()]) }
  const a = d.approval
  const more: [string, ReactNode][] = [['What the assistant found', <>
    <p>{d.service} was <b>{observed(d)}</b> when the assistant checked it. The cause is not known.</p>
    <Sources d={d} />
    <p className="m small">Runbook text and the report are shown as data. The assistant never follows instructions inside them.</p></>]]
  if (a) more.push(['What the approver sees', <>
    <p>One question, <b>“Restart {a.action.args.service}?”</b>, what each answer leads to, and this exact action:</p>
    <p className="mono">{actionLine(a)}</p></>])
  return (
    <>
      <h1 className="question">{d.state === 'VERIFIED' ? `${d.service} is running again`
        : d.service ? `${d.service} is ${observed(d)}` : d.title}</h1>
      <p className="sub">{d.service && `${environment(d.environment)}. `}Reported by {person(d.reporter)}, {when(d.created_at)}.</p>
      <div className="case">
        <WhatHappened d={d} />
        <div>
          {d.state === 'REPORTED' || d.state === 'ROUTED' ? <Investigate d={d} onDone={changed} />
            : <Fix d={d} now={now} onDone={changed} onDecide={(kind) => { pin(); setAsk(kind) }} />}
          {d.recommendation === 'RESTART' && <section className="panel gap" aria-labelledby="stands">
            <h2 id="stands">Where this stands</h2><Track d={d} /></section>}
        </div>
      </div>
      {d.recommendation && <DarkBar lead={<span className="m">More about this incident</span>} items={more} />}
      {ask && <DecideModal d={d} approve={ask === 'approve'} onClose={() => setAsk(null)} onDone={changed} />}
    </>
  )
}

/** One button press, its busy state and its error. */
function useAct(onDone: () => Promise<void>) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const act = async (path: string, body?: unknown) => {
    if (busy) return
    setBusy(true)
    setError('')
    try {
      await call('POST', path, body)
    } catch (e) {
      setError(explain(e))
    }
    await onDone() // also after an error: the page must show the state the server has
    setBusy(false)
  }
  return { busy, error, act }
}

function Investigate({ d, onDone }: { d: Detail; onDone: () => Promise<void> }) {
  const services = useLoad<{ targets: { service: string; environment: string }[] }>('/services')
  const [choice, setChoice] = useState('')
  const { busy, error, act } = useAct(onDone)
  const targets = services.data?.targets ?? []
  return (
    <form className="panel" onSubmit={(e) => {
      e.preventDefault()
      const [service, env] = choice.split('|')
      void act(`/incidents/${d.incident_id}/investigate`, { service, environment: env })
    }}>
      <div className="sub">Next step</div>
      <h2 className="verdict">Which service is this about?</h2>
      <p className="sub">You choose, not the assistant. It then checks that service and reads the runbook. It changes nothing.</p>
      <label className="lb" htmlFor="service">Service</label>
      <select id="service" className="field" value={choice} required onChange={(e) => setChoice(e.target.value)}>
        <option value="">Choose one</option>
        {['PRODUCTION', 'NONPROD'].map((env) => (
          <optgroup key={env} label={environment(env)}>
            {targets.filter((t) => t.environment === env).map((t) => (
              <option key={t.service} value={`${t.service}|${env}`}>{t.service}</option>))}
          </optgroup>))}
      </select>
      <Problem text={error || services.error} />
      <button className="btn pri auto" disabled={busy || !choice}>{busy ? 'Checking…' : 'Check it'}</button>
    </form>
  )
}

function Fix({ d, now, onDone, onDecide }: {
  d: Detail; now: number; onDone: () => Promise<void>; onDecide: (kind: 'approve' | 'reject') => void
}) {
  const { busy, error, act } = useAct(onDone)
  const a = d.approval
  const production = d.environment === 'PRODUCTION'
  if (d.state === 'STOPPED') return <Plain head="Stopped by a safety limit" tone="amb">
    The assistant reached its limit for one incident ({d.stop_code}). Nothing ran. Please handle this one by hand.</Plain>
  if (d.recommendation === 'NO_ACTION') return <Plain head="No restart needed" tone="grn">
    {d.service} was running when it was checked, so nothing is proposed. If the problem is real, look somewhere else.</Plain>
  if (d.recommendation === 'NO_EVIDENCE') return <Plain head="No runbook covers this" tone="amb">
    {d.service} is {observed(d)}, but no approved runbook was found, so nothing is proposed. Please handle this one by hand.</Plain>
  return (
    <section className="panel" aria-live="polite">
      <div className="sub">Suggested fix</div>
      <h2 className="verdict">Restart {d.service} once</h2>
      <p className="sub">{environment(d.environment)}. It is checked right after the restart.</p>
      {d.state === 'INVESTIGATED' && <div className="askrow">
        <button type="button" className="btn pri auto" disabled={busy}
          onClick={() => void act(`/incidents/${d.incident_id}/request-action`)}>
          {busy ? 'Sending…' : production ? 'Ask a manager to approve' : 'Ask a colleague to approve'}</button>
        <span className="sub">{production ? 'Only a manager can approve production changes.' : 'You cannot approve your own request.'}</span></div>}
      {d.state === 'AWAITING_APPROVAL' && a && (a.can_decide
        ? <div className="askrow"><button type="button" className="btn pri auto" onClick={() => onDecide('approve')}>Approve restart</button>
            <button type="button" className="btn dang auto" onClick={() => onDecide('reject')}>Reject</button>
            <span className="sub">{person(a.requested_by)} asked. Time left: {left(a.expires_at, now)}.</span></div>
        : <Note tone="amb"><b>Waiting for {production ? 'a manager' : 'a colleague'}.</b> Time left: {left(a.expires_at, now)}. Nothing runs before they say yes.</Note>)}
      {d.state === 'EXECUTING' && <Note tone="blue"><b>Approved by {person(a?.decided_by)}.</b> The restart is running.</Note>}
      {d.state === 'VERIFIED' && <Note tone="grn"><b>Fixed for now.</b> {d.service} is healthy. The cause is still open.</Note>}
      {d.state === 'REJECTED' && <Note tone="red"><b>{person(a?.decided_by)} said no.</b> Nothing ran.</Note>}
      {d.state === 'EXPIRED' && <Note tone="red"><b>The request expired.</b> Nobody answered in time, and nothing ran.</Note>}
      {d.state === 'FAILED' && <Note tone="red"><b>The restart did not work.</b> Do not restart again. Follow the runbook from here.</Note>}
      {d.state === 'UNKNOWN' && <Note tone="amb"><b>No clear answer from the restart.</b> It may or may not have happened, so it
        is never repeated by itself. Check the service by hand.</Note>}
      <Problem text={error} />
    </section>
  )
}

function Plain({ head, tone, children }: { head: string; tone: 'amb' | 'grn'; children: ReactNode }) {
  return (
    <section className="panel"><div className="sub">Result</div><h2 className="verdict">{head}</h2>
      <Note tone={tone}>{children}</Note></section>
  )
}
