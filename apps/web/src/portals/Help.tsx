import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { call, explain } from '../api'
import { day, person, when } from '../format'
import { useLoad, useOpenIncident } from '../hooks'
import type { Detail, Incident, Me, State } from '../types'
import { Loading, Pill, Problem } from '../ui'

const STEPS = ['Sent', 'IT is looking', 'Being fixed', 'Fixed']
const STEP: Record<State, number> = {
  REPORTED: 0, ROUTED: 1, INVESTIGATED: 1, AWAITING_APPROVAL: 1, EXECUTING: 2, VERIFIED: 4,
  FAILED: 1, UNKNOWN: 1, REJECTED: 1, EXPIRED: 1, STOPPED: 1,
}
// What the person who reported it is told. Plain, and never more than we know.
const SAYS: Record<string, string> = {
  INCIDENT_REPORTED: 'Thanks. I have sent this to IT. You can follow it on this page, and you do not need to explain it again.',
  WORKFLOW_INVESTIGATED: 'IT has looked at it and checked the service.',
  WORKFLOW_AWAITING_APPROVAL: 'IT has a fix ready. A second person must say yes before it runs.',
  WORKFLOW_EXECUTING: 'The fix is approved and running now.',
  WORKFLOW_VERIFIED: 'The service is healthy again. If it still does not work for you, send a new message.',
  WORKFLOW_REJECTED: 'The first idea was not approved. IT still has your request.',
  WORKFLOW_EXPIRED: 'The first idea was not approved in time. IT still has your request.',
  WORKFLOW_FAILED: 'The first fix did not work. IT still has your request.',
  WORKFLOW_UNKNOWN: 'The fix gave no clear answer, so a person is checking it.',
  WORKFLOW_STOPPED: 'This one needs a person. IT still has your request.',
}

/** One message box, two fields on the server: the first line, or the start of it, is the title. */
export function split(message: string): { title: string; description: string } {
  const text = message.trim()
  const line = (text.split(/\r?\n/)[0] ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim()
  if (line.length <= 120) return { title: line, description: text === line ? '' : text }
  const cut = line.slice(0, 117).replace(/\s+\S*$/, '')
  return { title: `${cut || line.slice(0, 117)}...`, description: text }
}

export default function Help({ me }: { me: Me }) {
  const [id, open] = useOpenIncident()
  const list = useLoad<{ incidents: Incident[] }>('/incidents', 10)
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const items = list.data?.incidents ?? []
  const active = items.filter((i) => i.incident_status === 'OPEN')
  const earlier = items.filter((i) => i.incident_status !== 'OPEN')

  const send = async (e: FormEvent) => {
    e.preventDefault()
    if (!message.trim() || busy) return
    setBusy(true)
    setError('')
    try {
      const made = await call<{ incident_id: string }>('POST', '/incidents', split(message))
      setMessage('')
      open(made.incident_id)
      void list.reload()
    } catch (err) {
      setError(explain(err)) // the message stays in the box
    } finally {
      setBusy(false)
    }
  }

  return (
    <main className="wrap help">
      <h1>How can we help, {person(me.email)}?</h1>
      <p className="sub">Tell us in your own words. IT takes over from there, and you will not need to explain again.</p>
      <div className="helpgrid">
        <div>
          {id ? <Talk key={id} id={id} onNew={() => open(null)} onMoved={list.reload} />
            : <div className="trans start"><p className="sub">What is wrong, and since when? What were you trying to do?</p></div>}
          <form className="compose" onSubmit={send}>
            <textarea aria-label="Your message" placeholder={id ? 'Something else? Type it here to send a new request' : 'Type here'}
              rows={2} maxLength={4000} value={message} aria-describedby="help-error"
              onChange={(e) => setMessage(e.target.value)} />
            <button className="btn pri" disabled={busy || !message.trim()}>{busy ? 'Sending…' : 'Send'}</button>
          </form>
          <Problem text={error} id="help-error" />
        </div>
        <aside aria-label="Your requests">
          {!list.data ? <Loading error={list.error} retry={list.reload} />
            : !active.length ? <div className="panel"><p className="sub">No open requests</p></div>
            : active.slice(0, 5).map((i, n) => (
              <Journey key={i.incident_id} i={i} full={i.incident_id === id || (!id && n === 0)} onOpen={open} />))}
          {earlier.length > 0 && <h2 className="sub">Earlier</h2>}
          {earlier.slice(0, 8).map((i) => (
            <button type="button" className="old" key={i.incident_id} onClick={() => open(i.incident_id)}>
              <span>{i.title}</span><Pill tone="grn">Fixed {day(i.updated_at)}</Pill></button>
          ))}
        </aside>
      </div>
    </main>
  )
}

function Journey({ i, full, onOpen }: { i: Incident; full: boolean; onOpen: (id: string) => void }) {
  const step = STEP[i.state]
  return (
    <div className="panel journey">
      <button type="button" className="rowbtn" onClick={() => onOpen(i.incident_id)}>{i.title}</button>
      {!full ? <p className="sub">{STEPS[step]}</p> : <ol>
        {STEPS.map((name, n) => (
          <li key={name} className={n < step ? 'done' : n === step ? 'now' : 'todo'} aria-current={n === step ? 'step' : undefined}>
            <i aria-hidden="true">{n < step ? '✓' : ''}</i><b>{name}</b></li>
        ))}</ol>}
    </div>
  )
}

function Talk({ id, onNew, onMoved }: { id: string; onNew: () => void; onMoved: () => void }) {
  const { data: d, error, reload } = useLoad<Detail>(`/incidents/${id}/detail`, 5)
  const end = useRef<HTMLDivElement>(null)
  const seen = useRef(0)
  const count = d?.timeline.length ?? 0
  useEffect(() => {
    if (count === seen.current) return
    if (seen.current) onMoved() // something new happened: the steps on the right move too
    seen.current = count
    end.current?.scrollIntoView?.({ block: 'nearest' })
  }, [count, onMoved])
  if (!d) return <div className="trans"><Loading error={error} retry={reload} /></div>
  return (
    <div className="trans" aria-live="polite">
      <Turn who="You" at={d.created_at} me><b>{d.title}</b>{d.description && <span className="text">{d.description}</span>}</Turn>
      {d.timeline.filter((e) => SAYS[e.code]).map((e) => <Turn key={e.code} who="NEXUS" at={e.at}>{SAYS[e.code]}</Turn>)}
      <div ref={end} className="turnend"><button type="button" className="link" onClick={onNew}>Start a new request</button></div>
    </div>
  )
}

function Turn({ who, at, me, children }: { who: string; at: string; me?: boolean; children: ReactNode }) {
  return (
    <div className="turn"><div className="who">{who}<small>{when(at)}</small></div>
      <div className={`say${me ? ' me' : ''}`}>{children}</div></div>
  )
}
