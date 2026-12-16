# design

The first drawings of the portals, kept only as history. Nothing in NEXUS uses these files. The real website is in
`apps/web` and looks different on purpose: it was redesigned after these prototypes.

- `portals/` has one self-contained HTML page per role (employee, operator, manager, admin, auditor). Open one in a
  browser to see the idea. The people, numbers and times in them are made up, and the buttons only change what the page
  shows. They never talk to a server.
- `portal_source/` holds the pieces those pages were built from. `build_portals.py` rebuilds the admin and auditor
  pages. `build.py` rebuilt the other three, but it points at a folder on the first author's old computer and no longer
  runs. Do not spend time fixing either of them.

If you want to change how NEXUS looks, change `apps/web/src`, not this folder.
