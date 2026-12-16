import { useEffect, useRef, useState, type FormEvent } from 'react'
import { call, explain } from '../api'
import { person, when } from '../format'
import { useLoad, useNow, useOneAtATime, useOpenIncident } from '../hooks'
import { Inbox, Line, type Stop } from '../incident'
import type { Detail, Incident, Me, State } from '../types'
import { Loading, Problem } from '../ui'

const STEPS: [string, string][] = [
  ['Sent', 'IT has your message'], ['IT is looking', 'They check what is wrong'], ['Being fixed', 'A fix is running'],
  ['Fixed', 'It works again'],
]
// Which of the four steps each state belongs to. A failed or rejected fix stays at "IT is looking" for the employee.
const STEP: Record<State, number> = {
  REPORTED: 0, ROUTED: 1, INVESTIGATED: 1, AWAITING_APPROVAL: 1, EXECUTING: 2, VERIFIED: 4,
  FAILED: 1, UNKNOWN: 1, REJECTED: 1, EXPIRED: 1, STOPPED: 1,
}
const HEAD = ['Sent to IT', 'IT is looking at this', 'It is being fixed now', '', 'This is fixed']
// What the person who reported it is told: plain, and never more than we know.
const SAYS: Record<string, string> = {
  INCIDENT_REPORTED: 'Thanks. I have sent this to IT. You can follow it on this page, and you do not need to explain it again.',
  WORKFLOW_INVESTIGATED: 'IT has looked at it and checked the service.',
  WORKFLOW_AWAITING_APPROVAL: 'IT has a fix ready. A second person must say yes before it runs.',
  WORKFLOW_EXECUTING: 'The fix is approved and running now.',
  WORKFLOW_VERIFIED: 'The service is healthy again. If it still does not work for you, send a new request.',
  WORKFLOW_REJECTED: 'The first idea was not approved. IT still has your request.',
  WORKFLOW_EXPIRED: 'The first idea was not approved in time. IT still has your request.',
  WORKFLOW_FAILED: 'The first fix did not work. IT still has your request.',
  WORKFLOW_UNKNOWN: 'The fix gave no clear answer, so a person is checking it.',
  WORKFLOW_STOPPED: 'This one needs a person. IT still has your request.',
}
// They only start the sentence; the person finishes it.
const STARTERS: [string, string][] = [
  ['Something shows an error', 'I see an error in '], ['Something is slow', 'This is very slow: '],
  ['I cannot sign in', 'I cannot sign in to '], ['Something else', ''],
]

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
  const now = useNow(30)
  const list = useLoad<{ incidents: Incident[] }>('/incidents', 10)
  const items = list.data?.incidents ?? []
  return (
    <main className="desk help">
      {!list.data ? <nav className="inbox" aria-label="Your requests"><Loading error={list.error} retry={list.reload} /></nav>
        : <Inbox title="Your requests" open={id} onOpen={open} now={now} name={(i) => [i.title, '']}
            status={(i) => i.state === 'VERIFIED' ? 'Fixed' : STEPS[STEP[i.state]]?.[0] ?? 'Closed'}
            top={<button type="button" className="btn wide" aria-current={id ? undefined : 'page'} onClick={() => open(null)}>+ New request</button>}
            groups={[
              { name: 'Open', items: items.filter((i) => i.incident_status === 'OPEN'), empty: 'No open requests' },
              { name: 'Closed', items: items.filter((i) => i.incident_status !== 'OPEN') },
            ]} />}
      <div className="case">
        {id ? <Follow key={id} id={id} onMoved={list.reload} />
          : <Ask name={person(me.email)} onSent={(made) => { open(made); void list.reload() }} />}
      </div>
    </main>
  )
}

function Ask({ name, onSent }: { name: string; onSent: (id: string) => void }) {
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const box = useRef<HTMLTextAreaElement>(null)
  const once = useOneAtATime()
  const send = (e: FormEvent) => {
    e.preventDefault()
    if (!message.trim()) return
    return once(async () => {
      setBusy(true)
      setError('')
      try {
        onSent((await call<{ incident_id: string }>('POST', '/incidents', split(message))).incident_id)
      } catch (err) {
        setError(explain(err)) // the text stays in the box so nothing has to be typed again
        setBusy(false)
      }
    })
  }
  const untouched = !message || STARTERS.some(([, text]) => text === message)
  return (
    <form className="ask" onSubmit={send}>
      <h1>How can we help, {name}?</h1>
      <p className="lead">Write it in your own words. You do not need to know the technical names.</p>
      <div className="starters" role="group" aria-label="Start with">
        {STARTERS.map(([label, text]) => (
          <button type="button" key={label} className="chip" disabled={!untouched}
            onClick={() => { setMessage(text); box.current?.focus() }}>{label}</button>))}
      </div>
      <label className="lb" htmlFor="message">What is wrong, and since when?</label>
      <textarea id="message" ref={box} className="field" rows={6} maxLength={4000} value={message} aria-describedby="help-error"
        placeholder="For example: customers cannot pay at checkout since 10:00. They see error 503."
        onChange={(e) => setMessage(e.target.value)} />
      <Problem text={error} id="help-error" />
      <div className="buttons"><button className="btn pri" disabled={busy || !message.trim()}>{busy ? 'Sending…' : 'Send to IT'}</button>
        <span className="sub">You can follow every step here.</span></div>
    </form>
  )
}

function Follow({ id, onMoved }: { id: string; onMoved: () => void }) {
  const { data: d, error, reload } = useLoad<Detail>(`/incidents/${id}/detail`, 5)
  const seen = useRef(0)
  const count = d?.timeline.length ?? 0
  useEffect(() => {
    if (count === seen.current) return
    if (seen.current) onMoved() // something new happened, so the list on the left may have changed too
    seen.current = count
  }, [count, onMoved])
  if (!d) return <Loading error={error} retry={reload} />
  const here = STEP[d.state]
  const closed = d.incident_status !== 'OPEN' && d.state !== 'VERIFIED'
  const stops = STEPS.map(([name, sub], n): Stop => ({ name, sub: n === Math.min(here, 3) && !closed ? sub : '', kind: n < here ? 'done' : n === here && !closed ? 'now' : 'todo' }))
  return (
    <>
      <h1>{closed ? 'This request is closed' : HEAD[here]}</h1>
      <blockquote className="yours"><b>{d.title}</b>{d.description && <span className="text">{d.description}</span>}
        <small>You, {when(d.created_at)}</small></blockquote>
      <Line stops={stops} label="Where your request is" />
      <section className="card" aria-labelledby="updates">
        <h2 id="updates">Updates</h2>
        <ol className="events" aria-live="polite">
          {d.timeline.filter((e) => SAYS[e.code]).reverse().map((e) => (
            <li key={e.code}><time dateTime={e.at}>{when(e.at)}</time><span>{SAYS[e.code]}</span></li>))}
        </ol>
      </section>
    </>
  )
}
