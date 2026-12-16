"""Starting the website on your own computer. The background jobs must use the same simulated services as the website,
otherwise an approved restart never becomes visible and the incident stays at EXECUTING."""
import threading

from nexus_api.scheduler import Job
from nexus_api.tools.simulated_mcp import SimulatedMcpServer
from nexus_api.web.__main__ import start_background_scheduler


def test_background_scheduler_drives_the_api_server_object_and_stops_cleanly():
    server = SimulatedMcpServer()
    seen, ran, closed = {}, threading.Event(), []

    def builder(executor, channel):
        seen["server"] = executor.server
        return [Job("probe", ran.set, 0.01)], lambda: closed.append(True)

    stop = start_background_scheduler(server, builder=builder)
    assert ran.wait(5), "the job never ran in the background thread"
    stop()
    assert seen["server"] is server
    assert closed == [True]
    assert not any(t.name == "nexus-scheduler" and t.is_alive() for t in threading.enumerate())
