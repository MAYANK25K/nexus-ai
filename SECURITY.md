# Security

NEXUS AI is a demo. Nobody outside the project has reviewed its security yet, so please do not use it for real work or
with real data.

## Found a problem?

Please do not open a public issue for it. Use
[Report a vulnerability](https://github.com/MAYANK25K/nexus-ai/security/advisories/new) instead. Only the owner of the
project can read it there. It helps to write down what you did, what happened, and what you expected.

This is a project of one person, so there is no promised answer time and no reward. Only the newest version on `main` gets
fixes.

## Good to know before you look

- The service that gets restarted is a simulation, and its faults are there on purpose.
- The demo server listens only on your own computer, without HTTPS.
- What is not built yet, or weak, is listed openly in [Project status](docs/PROJECT_STATUS.md).
- What we protect against, and how, is in the [threat model](docs/SECURITY_THREAT_MODEL.md).
