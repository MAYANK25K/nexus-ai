"""Starts the website on your own computer:  python -m nexus_api.web

Needs PYTHONPATH=apps/api;. and a filled .env. `python tools/demo.py start` does all of that for you.
Open exactly the address in NEXUS_WEB_ORIGIN. With http://127.0.0.1:8000 in the settings, signing in at
http://localhost:8000 fails, because for a browser those are two different websites.

The small repeating jobs run in a thread of this same process. They have to: the simulated services live in memory,
and a worker in another process would restart its own copy.
"""
import argparse
import threading

import uvicorn

from db.conn import load_env


def start_background_scheduler(server, builder=None):
    """Runs the jobs in a background thread against this `server` object. Returns a function that stops them."""
    from nexus_api.execution.executor import SimulatedRestartExecutor
    from nexus_api.scheduler import Scheduler, alert_on_failure, build_jobs
    from ops.alerts import AlertChannel

    builder = builder or build_jobs
    channel = AlertChannel.from_env()
    jobs, close = builder(executor=SimulatedRestartExecutor(server, timeout_seconds=5), channel=channel)
    sched = Scheduler(jobs, on_failure=alert_on_failure(channel))
    sched.sleep = sched.stopped.wait  # a normal sleep would make Ctrl+C wait for the next job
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
    setup_logging()  # from here on, errors are logged without their text, because it could contain personal data
    server = SimulatedMcpServer()
    stop = None if args.no_scheduler else start_background_scheduler(server)
    try:
        # 127.0.0.1 means that only this computer can reach it. For real use, put a server with https in front.
        uvicorn.run(create_app(mcp_server=server), host="127.0.0.1", port=8000, proxy_headers=False,
                    server_header=False, log_config=None, access_log=False)
    finally:
        if stop:
            stop()


if __name__ == "__main__":
    main()
