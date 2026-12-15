# Runs before any nexus_api module: keeps the vulnerable orjson from running (decision D-22).
from nexus_api import _orjson_guard

_orjson_guard.install()
