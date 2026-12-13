"""Export exact operation and HTTP schemas without starting application services."""
from __future__ import annotations

import json
from pathlib import Path

from skylee.main import app
from skylee.sovereign.service import catalog


def main():
    root = Path(__file__).resolve().parents[1]
    operations = catalog()
    http = app.openapi()
    for name, value in (("operation_catalog.json", operations), ("openapi.json", http)):
        (root / "docs" / name).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"operations": len(operations), "http_paths": len(http["paths"]),
                      "version": http["info"]["version"]}))


if __name__ == "__main__":
    main()
