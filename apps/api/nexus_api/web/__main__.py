"""Run the API for development:  python -m nexus_api.web   (needs PYTHONPATH=apps/api;. and a filled .env).

By default the periodic jobs (execution worker, reconciler, MFA resets, approval expiry, anchor) run in a
background thread of the same process. They must: the simulated MCP server lives in memory, so the worker has
to restart the SAME object the API shows. Use --no-scheduler to run the API alone (then run
`python -m nexus_api.scheduler` only once real integrations exist, Phase 4).

The screens: open http://127.0.0.1:8000/ui/login with NEXUS_WEB_ORIGIN=http://127.0.0.1:8000 (the Origin check is
exact, so use the same host in the browser). Browsers keep the Secure session cookie on this local address only.
"""
import argparse
import threading

import uvicorn

from db.conn import load_env


def start_background_scheduler(server, builder=None):
    """Start the scheduler in a daemon thread whose executor drives `server`. Returns a stop function."""
    from nexus_api.execution.executor import SimulatedRestartExecutor
    from nexus_api.scheduler import Scheduler, alert_on_failure, build_jobs
    from ops.alerts import AlertChannel

    builder = builder or build_jobs
    channel = AlertChannel.from_env()
    jobs, close = builder(executor=SimulatedRestartExecutor(server, timeout_seconds=5), channel=channel)
    sched = Scheduler(jobs, on_failure=alert_on_failure(channel))
    sched.sleep = sched.stopped.wait  # wakes at once when stopped
    thread = threading.Thread(target=sched.run_forever, name="nexus-scheduler", daemon=True)
    thread.start()

    def stop() -> None:
        sched.stop()
        thread.join(timeout=30)
        close()
    return stop


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Run the NEXUS API (development).")
    parser.add_argument("--no-scheduler", action="store_true", help="do not run the periodic jobs in this process")
    args = parser.parse_args(argv)
    load_env()
    from nexus_api.tools.simulated_mcp import SimulatedMcpServer
    from nexus_api.web.app import create_app
    from ops.logs import setup_logging
    setup_logging()  # JSON lines without secrets or personal data (LOG-01)
    server = SimulatedMcpServer()
    stop = None if args.no_scheduler else start_background_scheduler(server)
    try:
        # Bound to this computer only. Production runs behind a TLS proxy (Phase 9).
        uvicorn.run(create_app(mcp_server=server), host="127.0.0.1", port=8000, proxy_headers=False,
                    server_header=False, log_config=None, access_log=False)
    finally:
        if stop:
            stop()


if __name__ == "__main__":
    main()
