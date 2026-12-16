import { useState, type ReactNode } from 'react'
import { call, explain } from '../api'
import { environment, left, person, when } from '../format'
import { useLoad, useNarrow, useNow, useOneAtATime, useOpenIncident } from '../hooks'
import {
  Back, DecideModal, Decision, Facts, Fold, Handoff, History, Inbox, observed, Outcome, Sources, useFollow,
} from '../incident'
import type { Detail, Incident } from '../types'
import { Loading, Note, Problem } from '../ui'

const newest = (a: Incident, b: Incident) => b.created_at.localeCompare(a.created_at)

export default function Operations() {
  const [id, open] = useOpenIncident()
  const now = useNow()
  const narrow = useNarrow()
  const list = useLoad<{ incidents: Incident[] }>('/incidents', 10)
  if (!list.data) return <main className="page"><Loading error={list.error} retry={list.reload} /></main>
  // Three groups: waiting on IT, waiting on someone else or running, and finished.
  const all = [...list.data.incidents].sort(newest)
  const done = all.filter((i) => i.state === 'VERIFIED' || i.incident_status === 'CLOSED')
  const others = all.filter((i) => !done.includes(i) && (i.state === 'AWAITING_APPROVAL' || i.state === 'EXECUTING'))
  const mine = all.filter((i) => !done.includes(i) && !others.includes(i))
  const shown = id ?? (narrow ? null : [...mine, ...others, ...done][0]?.incident_id ?? null)
  return (
    <main className={id ? 'desk opened' : 'desk'}>
      <Inbox title="Incidents" open={shown} onOpen={open} now={now} groups={[
        { name: 'Needs IT', items: mine, turn: true, empty: 'Nothing needs you. New reports appear here by themselves.' },
        { name: 'Waiting or running', items: others },
        { name: 'Done', items: done },
      ]} name={(i) => i.service ? [i.service, i.title] : [i.title, `Reported by ${person(i.reporter)}`]} />
      <div className="case">
        {list.error && <Note tone="amb">{list.error}</Note>}
        {shown ? <Case key={shown} id={shown} now={now} pin={() => { if (!id) open(shown) }} back={() => open(null)} refresh={list.reload} />
          : <div className="nothing"><h1>All quiet</h1><p>There are no incidents.</p></div>}
      </div>
    </main>
  )
}

function Case({ id, now, pin, back, refresh }: {
  id: string; now: number; pin: () => void; back: () => void; refresh: () => Promise<void>
}) {
  const { data: d, error, reload } = useLoad<Detail>(`/incidents/${id}/detail`)
  const [ask, setAsk] = useState<'approve' | 'reject' | null>(null)
  useFollow(d, async () => { await Promise.all([reload(), refresh()]) })
  if (!d) return <Loading error={error} retry={reload} />
  const changed = async () => { pin(); await Promise.all([reload(), refresh()]) }
  return (
    <>
      <Back onBack={back} />
      <h1>{d.state === 'VERIFIED' ? `${d.service} is running again` : d.service ? `${d.service} is ${observed(d)}` : d.title}</h1>
      <p className="lead">{d.service && `${environment(d.environment)}. `}Reported by {person(d.reporter)}, {when(d.created_at)}.</p>
      <Handoff d={d} now={now} />
      <div className="cols">
        <div>
          {d.state === 'REPORTED' || d.state === 'ROUTED' ? <Investigate d={d} onDone={changed} />
            : <Next d={d} now={now} onDone={changed} onDecide={(kind) => { pin(); setAsk(kind) }} />}
          {d.recommendation && <Fold title="What NEXUS found">
            <p>{d.service} was <b>{observed(d)}</b> when it was checked. The cause is not known.</p>
            <Sources d={d} />
            <p className="sub">Runbook text and the report are shown as data. The assistant never follows instructions inside them.</p>
          </Fold>}
          <History d={d} />
        </div>
        <Facts d={d} />
      </div>
      {ask && <DecideModal d={d} approve={ask === 'approve'} onClose={() => setAsk(null)} onDone={changed} />}
    </>
  )
}

/** One button press, its busy state and its error. */
function useAct(onDone: () => Promise<void>) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const once = useOneAtATime()
  const act = (path: string, body?: unknown) => once(async () => {
    setBusy(true)
    setError('')
    try {
      await call('POST', path, body)
    } catch (e) {
      setError(explain(e))
    }
    await onDone() // also after an error, so that the page shows what the server really has
    setBusy(false)
  })
  return { busy, error, act }
}

function Investigate({ d, onDone }: { d: Detail; onDone: () => Promise<void> }) {
  const services = useLoad<{ targets: { service: string; environment: string }[] }>('/services')
  const [choice, setChoice] = useState('')
  const { busy, error, act } = useAct(onDone)
  const targets = services.data?.targets ?? []
  return (
    <form className="card turn" onSubmit={(e) => {
      e.preventDefault()
      const [service, env] = choice.split('|')
      void act(`/incidents/${d.incident_id}/investigate`, { service, environment: env })
    }}>
      <h2>Which service is this about?</h2>
      <p>NEXUS checks the service you choose and reads its runbook. Checking changes nothing.</p>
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
      <div className="buttons"><button className="btn pri" disabled={busy || !choice}>{busy ? 'Checking…' : 'Check it'}</button></div>
    </form>
  )
}

function Next({ d, now, onDone, onDecide }: {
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
  if (d.state === 'INVESTIGATED') return (
    <section className="card turn">
      <h2>Suggested fix: restart {d.service} once</h2>
      <p>{production ? 'Only a manager can approve changes in production.' : 'A colleague must approve it. You cannot approve your own request.'}{' '}
        Nothing runs before they say yes.</p>
      <Problem text={error} />
      <div className="buttons"><button type="button" className="btn pri" disabled={busy}
        onClick={() => void act(`/incidents/${d.incident_id}/request-action`)}>
        {busy ? 'Sending…' : production ? 'Ask a manager to approve' : 'Ask a colleague to approve'}</button></div>
    </section>
  )
  if (d.state === 'AWAITING_APPROVAL' && a) return a.can_decide ? <Decision d={d} now={now} onDecide={onDecide} /> : (
    <section className="card" aria-live="polite">
      <h2>Waiting for {production ? 'a manager' : 'a colleague'}</h2>
      <p>You have nothing to do now. {new Date(a.expires_at).getTime() <= now ? 'The time to answer has run out'
        : `They have ${left(a.expires_at, now)} to answer`}, and nothing runs before they say yes.</p>
    </section>
  )
  return <Outcome d={d} />
}

function Plain({ head, tone, children }: { head: string; tone: 'amb' | 'grn'; children: ReactNode }) {
  return <section className={`card t-${tone}`}><h2>{head}</h2><p>{children}</p></section>
}
