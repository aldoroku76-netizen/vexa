"""Module and PyInstaller freeze entrypoint for VEXA Forensic Suite."""

from vexa.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
