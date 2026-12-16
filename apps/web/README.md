# apps/web

The five portals (Help, Operations, Approvals, Admin, Audit) in React and TypeScript. The design rules are
decision D-20 in `docs/SECURITY_DECISIONS.md`, and why they are built this way is D-38.

```
npm ci            # exact, hash-checked packages; install scripts are off (.npmrc)
npm test
npm run build     # writes dist/, which the API serves at /app/
```

There is no separate development server: the API accepts requests from its own address only. While working, run
`npx vite build --watch`, and restart the API after a build (it reads the file list once, at start).

| File | What it holds |
|---|---|
| `src/api.ts` | Every request: session, CSRF token, errors in plain words |
| `src/incident.tsx` | What the portals share: the list, the line that shows who has the problem now, the decision |
| `src/portals/` | One file per role, loaded only for that role |
| `src/styles.css` | The design's colours, type and layout |
