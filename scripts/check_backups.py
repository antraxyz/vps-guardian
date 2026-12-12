from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path


def collect_backups(config: dict) -> dict:
    paths = config.get("backups", {}).get("search_paths", [])
    min_size = int(config.get("backups", {}).get("min_size_bytes", 1024))
    found = []
    scanned = []
    for base in paths:
        p = Path(base)
        scanned.append({"path": base, "exists": p.exists(), "readable": os.access(str(p), os.R_OK)})
        if not p.exists() or not p.is_dir():
            continue
        try:
            for entry in p.rglob("*"):
                try:
                    if not entry.is_file():
                        continue
                    st = entry.stat()
                    if st.st_size < min_size:
                        continue
                    # consider backup-like names/extensions
                    name = entry.name.lower()
                    if not any(x in name for x in [".sql", ".dump", ".tar", ".gz", ".zip", ".bak", "backup", ".zst", ".xz"]):
                        continue
                    found.append({
                        "path": str(entry),
                        "size_bytes": st.st_size,
                        "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
                        "age_hours": round((datetime.now(timezone.utc).timestamp() - st.st_mtime) / 3600, 2),
                    })
                except Exception:
                    continue
        except Exception:
            continue

    found.sort(key=lambda x: x.get("age_hours", 10**9))
    latest = found[0] if found else None
    return {
        "ok": latest is not None,
        "scanned_paths": scanned,
        "found_count": len(found),
        "latest": latest,
        "recent": found[:10],
    }
