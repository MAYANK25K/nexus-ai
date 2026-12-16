import { useState, type FormEvent } from 'react'
import { call, explain } from '../api'
import { person, ROLE_NAMES, when } from '../format'
import { useLoad } from '../hooks'
import type { Me, Person, Role } from '../types'
import { CodeInput, Loading, Note, Pill, Problem } from '../ui'

export default function Admin({ me }: { me: Me }) {
  const { data, error, reload } = useLoad<{ users: Person[] }>('/admin/users')
  const [search, setSearch] = useState('')
  const [role, setRole] = useState('')
  const [chosen, setChosen] = useState<string | null>(null)
  const people = data?.users ?? []
  const text = search.trim().toLowerCase()
  const shown = people.filter((p) => (!role || p.role === role) && p.email.toLowerCase().includes(text))
  const someone = people.find((p) => p.user_id === chosen)
  const locked = people.filter((p) => p.role !== 'EMPLOYEE' && !p.mfa).length
  return (
    <main className="split">
      <div className="lpane">
        <h1>People and access</h1>
        <p className="sub">{me.organisation}. Anyone who can approve, administer or audit must use a sign-in code.</p>
        <div className="filters">
          <div><label htmlFor="search">Search</label>
            <input id="search" className="field" type="search" placeholder="Email address" value={search}
              onChange={(e) => setSearch(e.target.value)} /></div>
          <div><label htmlFor="role">Role</label>
            <select id="role" className="field" value={role} onChange={(e) => setRole(e.target.value)}>
              <option value="">All roles</option>
              {Object.entries(ROLE_NAMES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></div>
        </div>
        {!data ? <Loading error={error} retry={reload} /> : <>
          <table className="tbl">
            <thead><tr><th scope="col">Person</th><th scope="col">Role</th><th scope="col">Sign-in code</th>
              <th scope="col">Status</th></tr></thead>
            <tbody>{shown.map((p) => (
              <tr key={p.user_id} className={p.user_id === chosen ? 'sel' : ''} onClick={() => setChosen(p.user_id)}>
                <td><button type="button" className="rowbtn" aria-pressed={p.user_id === chosen}>{p.email}</button></td>
                <td>{ROLE_NAMES[p.role]}</td>
                <td>{p.reset_id ? <Pill tone="amb">Reset running</Pill> : p.mfa ? <Pill tone="grn">✓ On</Pill>
                  : p.role === 'EMPLOYEE' ? <Pill tone="gry">Not required</Pill> : <Pill tone="amb">! Not set up</Pill>}</td>
                <td>{p.you ? 'This is you' : p.status === 'active' ? 'Active' : 'Disabled'}</td>
              </tr>))}</tbody>
          </table>
          <div className="foot"><div>
            <p>{shown.length === people.length ? `${people.length} people.` : `${shown.length} of ${people.length} people.`}
              {locked > 0 && ` ${locked} cannot use their role until a sign-in code is set up.`}</p>
            <p>Your own role and sign-in code can only be changed by another Org Admin.</p></div></div>
        </>}
      </div>
      <div className="rpane">
        {someone ? <Change key={someone.user_id} p={someone} onChanged={reload} />
          : <><h2>Choose a person</h2><div className="empty">Sign-in code resets and role changes happen here. Both need your
              password and a new sign-in code.</div></>}
      </div>
    </main>
  )
}

function Change({ p, onChanged }: { p: Person; onChanged: () => Promise<void> }) {
  const [what, setWhat] = useState<'reset' | 'role'>(p.mfa ? 'reset' : 'role')
  const [role, setRole] = useState<Role>(p.role)
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [done, setDone] = useState('')
  const name = person(p.email)

  const run = async (work: () => Promise<string>) => {
    if (busy) return
    setBusy(true)
    setError('')
    setDone('')
    try {
      setDone(await work())
    } catch (e) {
      setError(explain(e))
    }
    setPassword('')
    setCode('')
    await onChanged()
    setBusy(false)
  }
  const submit = (e: FormEvent) => {
    e.preventDefault()
    void run(async () => {
      // the code first: it starts a new session, and the password is then confirmed in that session
      await call('POST', '/auth/mfa/verify', { code })
      await call('POST', '/auth/reauth', { password })
      if (what === 'reset') {
        await call('POST', `/admin/users/${p.user_id}/mfa-reset`)
        return 'The reset has started. It takes effect in 24 hours.'
      }
      await call('PUT', `/admin/users/${p.user_id}/role`, { role })
      return `${name} is now ${ROLE_NAMES[role]} and was signed out everywhere.`
    })
  }
  const cancel = () => void run(async () => {
    await call('POST', `/auth/mfa-reset/${p.reset_id}/cancel`)
    return 'The reset was cancelled.'
  })
  if (p.you) return (
    <><h2>{name}</h2><p className="sub">{ROLE_NAMES[p.role]}, {p.email}</p>
      <div className="empty">This is you. Another Org Admin must change your role or sign-in code.</div></>
  )
  return (
    <>
      <h2>{name}</h2>
      <p className="sub">{ROLE_NAMES[p.role]}, {p.email}</p>
      <div className="seg" role="group" aria-label="What to change">
        <button type="button" aria-pressed={what === 'reset'} onClick={() => setWhat('reset')}>Reset sign-in code</button>
        <button type="button" aria-pressed={what === 'role'} onClick={() => setWhat('role')}>Change role</button>
      </div>
      {what === 'reset' && p.reset_id ? <>
        <Note tone="amb"><b>A reset is running.</b> It takes effect {when(p.reset_effective_at)}. {name} can cancel it too.</Note>
        <button type="button" className="btn gap" disabled={busy} onClick={cancel}>Cancel the reset</button></>
        : what === 'reset' && !p.mfa
          ? <div className="empty">{name} has no sign-in code yet, so there is nothing to reset. It is set up at the next sign-in.</div>
          : <form onSubmit={submit}>
            <dl className="kv">{what === 'reset' ? <>
              <dt>Takes effect</dt><dd>In 24 hours, not now</dd>
              <dt>Can cancel</dt><dd>{name}, or any Org Admin, before then</dd>
              <dt>Afterwards</dt><dd>{name} is signed out and must set up a new code</dd></>
              : <><dt>Takes effect</dt><dd>At once. {name} is signed out everywhere</dd></>}
              <dt>Recorded</dt><dd>In the audit record, with your name</dd></dl>
            {what === 'role' && <><label className="lb" htmlFor="newrole">New role</label>
              <select id="newrole" className="field" value={role} onChange={(e) => setRole(e.target.value as Role)}>
                {Object.entries(ROLE_NAMES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></>}
            <label className="lb" htmlFor="pw">Your password</label>
            <input id="pw" className="field" type="password" autoComplete="current-password" value={password}
              onChange={(e) => setPassword(e.target.value)} />
            <CodeInput label="Your sign-in code" value={code} onChange={setCode} describedBy="change-error" />
            <button className="btn pri gap" disabled={busy || !password || code.length !== 6 || (what === 'role' && role === p.role)}>
              {busy ? 'Sending…' : what === 'reset' ? 'Start the 24-hour reset' : `Change role to ${ROLE_NAMES[role]}`}</button>
          </form>}
      <Problem text={error} id="change-error" />
      <p className="okline" role="status">{done}</p>
    </>
  )
}
