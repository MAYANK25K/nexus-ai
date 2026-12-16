# worker

There is no code here. The worker that runs approved actions is in
[`apps/api/nexus_api/execution/worker.py`](../apps/api/nexus_api/execution/worker.py), and
[`apps/api/nexus_api/scheduler.py`](../apps/api/nexus_api/scheduler.py) starts it.

Please keep the folder: the security scans in CI list it by name. If the worker becomes its own
program one day, it can move in here.
