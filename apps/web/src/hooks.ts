import { useCallback, useEffect, useRef, useState } from 'react'
import { call, explain } from './api'

// Every request keeps the session alive, so a page that asks by itself would switch off the server's idle sign-out.
// After five minutes without a touch, a key or a click the page stops asking, and the idle limit works as intended.
const AWAY_MS = 5 * 60 * 1000
let lastTouch = Date.now()
for (const kind of ['pointerdown', 'pointermove', 'keydown', 'wheel']) {
  window.addEventListener(kind, () => { lastTouch = Date.now() }, { passive: true, capture: true })
}
export const mayAskAgain = () => !document.hidden && Date.now() - lastTouch < AWAY_MS

/** Loads `path` now and again every `seconds` while someone is there. `path` null: nothing to load. */
export function useLoad<T>(path: string | null, seconds = 0) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState('')
  const current = useRef(path)
  current.current = path
  const load = useCallback(async () => {
    if (!path) return
    try {
      const fresh = await call<T>('GET', path)
      if (current.current !== path) return // another incident was opened meanwhile
      setData(fresh)
      setError('')
    } catch (e) {
      if (current.current === path) setError(explain(e))
    }
  }, [path])
  useEffect(() => {
    setData(null)
    setError('')
    void load()
    if (!seconds) return
    const timer = setInterval(() => { if (mayAskAgain()) void load() }, seconds * 1000)
    return () => clearInterval(timer)
  }, [load, seconds])
  return { data, error, reload: load }
}

const PHONE = '(max-width: 860px)'

/** On a phone the list and the open item are two pages, so nothing is opened before someone chooses it. */
export function useNarrow() {
  const [narrow, setNarrow] = useState(() => window.matchMedia?.(PHONE).matches ?? false)
  useEffect(() => {
    const query = window.matchMedia?.(PHONE)
    if (!query) return
    const change = () => setNarrow(query.matches)
    query.addEventListener('change', change)
    return () => query.removeEventListener('change', change)
  }, [])
  return narrow
}

/** The current time, moving every few seconds, so time left never stands still. */
export function useNow(seconds = 5) {
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), seconds * 1000)
    return () => clearInterval(timer)
  }, [seconds])
  return now
}

const ADDRESS = /^\/app\/incident\/([0-9a-f-]{36})$/

/** The open incident lives in the address, so it can be reloaded, shared with a colleague and left with Back. */
export function useOpenIncident(): [string | null, (id: string | null) => void] {
  const read = () => ADDRESS.exec(window.location.pathname)?.[1] ?? null
  const [id, setId] = useState(read)
  useEffect(() => {
    const back = () => setId(read())
    window.addEventListener('popstate', back)
    return () => window.removeEventListener('popstate', back)
  }, [])
  const open = useCallback((next: string | null) => {
    window.history.pushState(null, '', next ? `/app/incident/${next}` : '/app/')
    setId(next)
  }, [])
  return [id, open]
}
