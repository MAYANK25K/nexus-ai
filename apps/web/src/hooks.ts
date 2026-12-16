import { useCallback, useEffect, useRef, useState } from 'react'
import { call, explain } from './api'

// Each request keeps the session alive. A page that kept asking for news on its own would therefore never let the
// server's idle sign-out happen. So after five minutes without a touch, key press or click, the page stops asking.
const AWAY_MS = 5 * 60 * 1000
let lastTouch = Date.now()
for (const kind of ['pointerdown', 'pointermove', 'keydown', 'wheel']) {
  window.addEventListener(kind, () => { lastTouch = Date.now() }, { passive: true, capture: true })
}
export const mayAskAgain = () => !document.hidden && Date.now() - lastTouch < AWAY_MS

/** Loads `path` now, and again every `seconds` while someone is at the screen. A null path loads nothing. */
export function useLoad<T>(path: string | null, seconds = 0) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState('')
  const current = useRef(path)
  current.current = path
  const latest = useRef(0)
  const load = useCallback(async () => {
    if (!path) return
    // Two loads can be on their way at once, for example a timer and a reload after a click. Only the newest one
    // may write, otherwise a slow old answer would put old data back on the screen.
    const mine = ++latest.current
    const wanted = () => current.current === path && latest.current === mine
    try {
      const fresh = await call<T>('GET', path)
      if (!wanted()) return
      setData(fresh)
      setError('')
    } catch (e) {
      if (wanted()) setError(explain(e))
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

/** Lets an action start only when the last one has finished. Pressing a button twice in the same moment would get past
 *  a `busy` state, because the screen has not been redrawn yet, but it cannot get past this flag. */
export function useOneAtATime() {
  const running = useRef(false)
  return useCallback(async (work: () => Promise<void>) => {
    if (running.current) return
    running.current = true
    try {
      await work()
    } finally {
      running.current = false
    }
  }, [])
}

const PHONE = '(max-width: 860px)'

/** On a phone the list and the open item are two separate screens, so nothing opens until someone picks it. */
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

/** The current time, refreshed every few seconds so that a countdown on screen keeps moving. */
export function useNow(seconds = 5) {
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), seconds * 1000)
    return () => clearInterval(timer)
  }, [seconds])
  return now
}

const ADDRESS = /^\/app\/incident\/([0-9a-f-]{36})$/

/** The open incident is kept in the address bar, so a reload, a link to a colleague and the Back button all work. */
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
