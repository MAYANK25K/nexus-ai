"""Run the API for development:  python -m nexus_api.web   (needs PYTHONPATH=apps/api;. and a filled .env)."""
import uvicorn

from db.conn import load_env


def main() -> None:
    load_env()
    from nexus_api.web.app import create_app
    # Bound to this computer only. Production runs behind a TLS proxy (Phase 9).
    uvicorn.run(create_app(), host="127.0.0.1", port=8000, proxy_headers=False, server_header=False)


if __name__ == "__main__":
    main()
