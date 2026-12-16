import { useState } from 'react'
import { environment, person, when } from '../format'
import { useLoad, useNarrow, useNow, useOpenIncident } from '../hooks'
import {
  actionLine, Back, DecideModal, Decision, Facts, Fold, Handoff, History, Inbox, observed, Outcome, Sources, useFollow,
} from '../incident'
import type { Detail, Incident } from '../types'
import { Loading, Note } from '../ui'

export default function Approvals() {
  const [id, open] = useOpenIncident()
  const now = useNow()
  const narrow = useNarrow()
  const list = useLoad<{ incidents: Incident[] }>('/incidents', 10)
  if (!list.data) return <main className="page"><Loading error={list.error} retry={list.reload} /></main>
  const all = list.data.incidents
  const queue = all.filter((i) => i.state === 'AWAITING_APPROVAL')
  const shown = id ?? (narrow ? null : queue[0]?.incident_id ?? null)
  return (
    <main className={id ? 'desk opened' : 'desk'}>
      <Inbox title="Approvals" open={shown} onOpen={open} now={now} name={(i) => [`Restart ${i.service ?? ''}`, i.title]} groups={[
        { name: 'Waiting for an answer', items: queue, turn: true, empty: 'Nothing is waiting. New requests appear here by themselves.' },
        { name: 'Already answered', items: all.filter((i) => i.approval_status && i.state !== 'AWAITING_APPROVAL') },
      ]} />
      <div className="case">
        {list.error && <Note tone="amb">{list.error}</Note>}
        {shown ? <Request key={shown} id={shown} now={now} pin={() => { if (!id) open(shown) }} back={() => open(null)} refresh={list.reload} />
          : <div className="nothing"><h1>You are all caught up</h1><p>Nothing needs your answer now.</p></div>}
      </div>
    </main>
  )
}

function Request({ id, now, pin, back, refresh }: {
  id: string; now: number; pin: () => void; back: () => void; refresh: () => Promise<void>
}) {
  const { data: d, error, reload } = useLoad<Detail>(`/incidents/${id}/detail`)
  const [ask, setAsk] = useState<'approve' | 'reject' | null>(null)
  const done = async () => { await Promise.all([reload(), refresh()]) }
  useFollow(d, done) // the list moves together with the page
  if (!d) return <Loading error={error} retry={reload} />
  const a = d.approval
  if (!a) return <><Back onBack={back} /><h1>{d.title}</h1><p>There is no request to decide here.</p></>
  const name = a.action.args.service ?? a.action.tool
  const waiting = d.state === 'AWAITING_APPROVAL'
  // Safety checks shown to the manager. Each one is worked out from what the server sent, nothing is assumed.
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
      <Back onBack={back} />
      <h1>Restart {name}{waiting ? '?' : ''}</h1>
      <p className="lead">{person(a.requested_by)} asked at {when(a.requested_at)}. {name} in{' '}
        {environment(d.environment).toLowerCase()} was {observed(d)} when it was checked.</p>
      <Handoff d={d} now={now} />
      <div className="cols">
        <div>
          {waiting ? <Decision d={d} now={now} onDecide={(kind) => { pin(); setAsk(kind) }} /> : <Outcome d={d} />}
          <Fold title={`${passed} of ${checks.length} safety checks passed`} open={passed < checks.length || undefined}>
            <ul className="checks">{checks.map(([text, ok]) => <li key={text} className={ok ? '' : 'no'}>{text}{ok ? '' : ': no'}</li>)}</ul>
            <p className="sub">Exact action: <span className="mono">{actionLine(a)}</span></p></Fold>
          <Fold title="Why a restart is suggested"><Sources d={d} /></Fold>
          <Fold title="What we do not know"><ul className="plain">
            <li>Why {name} was {observed(d)}. The check reads the state, not the cause.</li>
            <li>How many people are affected. Nobody has measured it.</li>
            <li>Whether it stays healthy. It is checked once, right after the restart.</li></ul></Fold>
          <History d={d} />
        </div>
        <Facts d={d} />
      </div>
      {ask && <DecideModal d={d} approve={ask === 'approve'} onClose={() => setAsk(null)} onDone={done} />}
    </>
  )
}
