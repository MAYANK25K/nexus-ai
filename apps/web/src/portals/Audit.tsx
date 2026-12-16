import { Fragment, useCallback, useEffect, useState } from 'react'
import { call, explain } from '../api'
import { auditName, person, when } from '../format'
import type { AuditCheck, AuditEvent, Me } from '../types'
import { Pill, Problem } from '../ui'

// Why there is no outside proof, for the two cases the server names. Other codes are shown as they are.
const WHY: Record<string, string> = {
  NOT_ANCHORED: 'No signed copy covers this record yet. They are written every hour.',
  ANCHORS_UNREADABLE: 'The folder with the signed copies cannot be read.',
}

export default function Audit({ me }: { me: Me }) {
  const [events, setEvents] = useState<AuditEvent[]>([])
  const [total, setTotal] = useState(0)
  const [check, setCheck] = useState<AuditCheck | null>(null)
  const [busy, setBusy] = useState(true)
  const [error, setError] = useState('')
  const [search, setSearch] = useState('')
  const [proof, setProof] = useState('')
  const [open, setOpen] = useState<number | null>(null)

  const load = useCallback(async (before?: number) => {
    const r = await call<{ events: AuditEvent[]; total: number }>('GET', `/audit/events?limit=50${before ? `&before=${before}` : ''}`)
    setTotal(r.total)
    setEvents((old) => before ? [...old, ...r.events] : r.events)
  }, [])
  const act = useCallback(async (work: () => Promise<void>) => {
    setBusy(true)
    setError('')
    try { await work() } catch (e) { setError(explain(e)) }
    setBusy(false)
  }, [])
  const runCheck = () => void act(async () => {
    setCheck(null) // never show the old answer while a new check runs
    setProof('')
    setCheck(await call<AuditCheck>('POST', '/audit/check'))
    await load()
  })
  useEffect(() => { void act(() => load()) }, [act, load])

  // An event counts as anchored only when the whole chain checked out and a signed copy covers its number.
  const broken = new Set(check?.findings.map((f) => f.seq))
  const anchored = (e: AuditEvent) =>
    !!check?.chain_ok && check.last_anchored_seq !== null && e.seq <= check.last_anchored_seq
  const text = search.trim().toLowerCase()
  const words = (e: AuditEvent) =>
    `${e.seq} ${e.actor ?? ''} ${e.action} ${auditName(e.action)} ${e.target_id ?? ''} ${JSON.stringify(e.payload)}`.toLowerCase()
  const shown = events.filter((e) => (!proof || (proof === 'yes') === anchored(e)) && (!text || words(e).includes(text)))
  const oldest = events[events.length - 1]?.seq ?? 1

  return (
    <main className="page">
      <h1>Audit record</h1>
      <p className="lead">Everything that happened in {me.organisation}, newest first. Nobody can edit it here.</p>
      <section className="card trust" aria-labelledby="trust">
        <div>
          <h2 id="trust">Can this record be trusted?</h2>
          {check ? <Verdict c={check} /> : <p>{busy ? 'Working…'
            : 'A check recomputes every event in order and compares the result with signed copies kept outside the database. The check itself is recorded.'}</p>}
          <Problem text={error} />
        </div>
        <button type="button" className={`btn ${check ? '' : 'pri'}`} disabled={busy} onClick={runCheck}>
          {check ? 'Run a new check' : 'Check it now'}</button>
      </section>
      <div className="filters">
        <div><label htmlFor="find">Search in the loaded events</label>
          <input id="find" className="field" type="search" placeholder="Person, event or id" value={search}
            onChange={(e) => setSearch(e.target.value)} /></div>
        <div><label htmlFor="proof">Proof</label>
          <select id="proof" className="field" value={proof} disabled={!check} onChange={(e) => setProof(e.target.value)}>
            <option value="">Any</option><option value="yes">Anchored</option><option value="no">Not yet anchored</option></select></div>
      </div>
      <table className="tbl">
        <thead><tr><th scope="col">Number</th><th scope="col">Time</th><th scope="col">Who</th>
          <th scope="col">What happened</th><th scope="col">Proof</th></tr></thead>
        <tbody>{shown.map((e) => (
          <Fragment key={e.seq}>
            <tr data-row onClick={() => setOpen(open === e.seq ? null : e.seq)}>
              <td><button type="button" className="rowbtn" aria-expanded={open === e.seq}
                aria-label={`Event ${e.seq}, ${auditName(e.action)}`}>{e.seq}</button></td>
              <td><time dateTime={e.at}>{when(e.at)}</time></td>
              <td title={e.actor ?? undefined}>{e.actor ? person(e.actor) : e.actor_id ? 'Someone who has left' : 'NEXUS'}</td>
              <td>{auditName(e.action)}</td>
              <td>{!check ? <Pill tone="gry">Not checked</Pill> : broken.has(e.seq) ? <Pill tone="red">× Does not match</Pill>
                : anchored(e) ? <Pill tone="grn">✓ Anchored</Pill> : <Pill tone="amb">● Not yet anchored</Pill>}</td>
            </tr>
            {open === e.seq && <tr className="det"><td colSpan={5}><dl className="evt">
              <dt>Code</dt><dd className="mono">{e.action}</dd>
              {e.target_id && <><dt>About</dt><dd className="mono">{e.target_type} {e.target_id}</dd></>}
              {Object.entries(e.payload).map(([k, v]) => (
                <Fragment key={k}><dt>{k}</dt><dd className="mono">{String(v)}</dd></Fragment>))}
              <dt>Hash</dt><dd className="mono">{e.event_hash}</dd></dl></td></tr>}
          </Fragment>))}</tbody>
      </table>
      <div className="foot">
        <p>{text || proof ? `${shown.length} match in the ${events.length} loaded events.` : `Showing ${events.length} of ${total} events.`}</p>
        {oldest > 1 && <button type="button" className="btn" disabled={busy} onClick={() => void act(() => load(oldest))}>Load older events</button>}
      </div>
    </main>
  )
}

function Verdict({ c }: { c: AuditCheck }) {
  // Green needs both: an intact chain and signed copies from outside that are all accepted.
  const outside = c.anchors === 'OK'
  const kind = !c.chain_ok ? 'bad' : outside && !c.rejected_anchors ? 'ok' : 'unk'
  return (
    <div role="status">
      <p className="sub">Checked {when(c.checked_at)}, {c.events} events.</p>
      <div className={`verdict ${kind}`}>
        <i aria-hidden="true">{kind === 'ok' ? '✓' : kind === 'bad' ? '×' : '!'}</i>
        <span><b>{kind === 'ok' ? 'Record verified' : kind === 'bad' ? 'The record was changed' : 'No complete outside proof'}</b>
          {kind === 'ok' ? 'No missing, changed or reordered events' : kind === 'bad'
            ? `${c.finding_count} ${c.finding_count === 1 ? 'problem' : 'problems'} found. Keep this database as it is and tell your security contact.`
            : 'The events fit together, but this was checked inside NEXUS only'}</span>
      </div>
      {!c.chain_ok && <ul className="plain mono">{c.findings.map((f, n) => <li key={n}>Event {f.seq}: {f.code}</li>)}</ul>}
      <dl className="answers">
        {outside ? <>
          <dt>Anchored to</dt><dd>Event {c.last_anchored_seq}, signed {when(c.last_anchor_at)}</dd>
          <dt>Not yet</dt><dd className={c.unanchored_events ? 'warn' : ''}>{c.unanchored_events
            ? `${c.unanchored_events} newer ${c.unanchored_events === 1 ? 'event' : 'events'}. Checked here, but with no outside proof yet.` : 'Nothing. Every event is covered.'}</dd>
        </> : <><dt>Outside proof</dt><dd className="warn">{WHY[c.anchors] ?? `The list of trusted keys cannot be used (${c.anchors}).`}</dd></>}
        {c.rejected_anchors > 0 && <><dt>Refused</dt><dd className="warn">{c.rejected_anchors} signed copies could not be trusted and were not used.</dd></>}
        {c.key_fingerprints.map((k) => (
          <Fragment key={k}><dt>Key to trust</dt><dd className="mono">{k.slice(0, 32).toUpperCase().match(/.{4}/g)!.join(' ')}</dd></Fragment>))}
      </dl>
      {c.key_fingerprints.length > 0 && <p className="sub">Compare this with the key written down outside NEXUS. Do not trust it
        only because it is shown here.</p>}
    </div>
  )
}
