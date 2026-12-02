"""Entry point for the compiled (Nuitka) RADIS binary.

A normal source image runs `uvicorn main:app`. The compiled image has no readable `.py`, so uvicorn is started
from here instead, with the same options. This module is the thing Nuitka compiles into the native binary; it
pulls in `main` (the FastAPI app) and the whole application with it.
"""
import os


def main() -> None:
    import uvicorn
    # import the app object directly (not "main:app" by string) so Nuitka links it into the binary
    from main import app

    host = os.environ.get("RADIS_BIND_HOST", "0.0.0.0")
    port = int(os.environ.get("RADIS_BIND_PORT", "8000"))
    uvicorn.run(
        app,
        host=host,
        port=port,
        proxy_headers=True,
        forwarded_allow_ips="*",
        # a single worker in-process: the compiled binary is the process, no reload, no import-string reloads
        log_level=os.environ.get("RADIS_LOG_LEVEL", "info"),
    )


if __name__ == "__main__":
    main()
