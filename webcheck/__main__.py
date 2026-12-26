"""Command line: ``python -m webcheck migrate`` applies database migrations.

Commands:
    migrate [revision]   upgrade to ``revision`` (default: head)
    current              print the database's current revision

The database URL comes from WEBCHECK_DATABASE_URL and is never printed.
"""
from __future__ import annotations

import os
import sys


def main(argv: list[str]) -> int:
    url = os.environ.get("WEBCHECK_DATABASE_URL")
    if not url:
        print("Set WEBCHECK_DATABASE_URL first.", file=sys.stderr)
        return 2
    cmd = argv[0] if argv else "migrate"
    from alembic import command

    from webcheck.db import alembic_config
    cfg = alembic_config(url)
    if cmd == "migrate":
        command.upgrade(cfg, argv[1] if len(argv) > 1 else "head")
        return 0
    if cmd == "current":
        command.current(cfg)
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
