"""Opt-in secure-ish single-user local launcher for THE GUARD.

One command starts on IPv4 loopback, using an ephemeral process-only key
when necessary. This is local convenience access, NOT identity or public
deployment authentication. Does not print the key.
"""
from __future__ import annotations

import os
import secrets


def configure_local_environment(environ=None):
    target = os.environ if environ is None else environ
    old = target.get("GUARD_DEMO_API_KEY", "")
    if old and len(old) < 16:
        raise ValueError("Existing GUARD_DEMO_API_KEY is too short")
    target["GUARD_LOCAL_AUTO_AUTH"] = "1"
    if not old:
        target["GUARD_DEMO_API_KEY"] = secrets.token_hex(32)
    return target


def main():
    from pathlib import Path
    project = Path(__file__).resolve().parents[1]
    os.chdir(project)
    try:
        configure_local_environment()
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    try:
        import uvicorn
    except ImportError as exc:
        raise SystemExit("Install requirements-api.txt in your virtual environment") from exc
    print("THE GUARD | Local session mode")
    print("Open http://127.0.0.1:8000/#overview")
    print("The demo key stays in the server process; no browser key entry required.")
    print("Local trusted Windows account only; Ctrl+C stops the server.")
    uvicorn.run("backend.main:app", host="127.0.0.1", port=8000,
                workers=1, reload=False, proxy_headers=False, log_level="info")


if __name__ == "__main__":
    main()
