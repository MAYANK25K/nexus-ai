# apps/web

The five portals (Help, Operations, Approvals, Admin, Audit) in React and TypeScript. The design they follow is in
`design/portals`; why they are built this way is decision D-38 in `docs/SECURITY_DECISIONS.md`.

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
| `src/incident.tsx` | What Operations and Approvals share, including the decision dialog |
| `src/portals/` | One file per role, loaded only for that role |
| `src/styles.css` | The design's colours, type and layout |
