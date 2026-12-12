from __future__ import annotations

from pathlib import Path

from engine.common import BASE_DIR, atomic_append_jsonl, load_json, now_iso


def append_history(snapshot: dict, alert_result: dict, config: dict) -> Path:
    history_dir = BASE_DIR / config["paths"]["history_dir"]
    history_dir.mkdir(parents=True, exist_ok=True)
    # monthly file to limit size
    name = now_iso()[:7]  # YYYY-MM
    path = history_dir / f"snapshots-{name}.jsonl"
    entry = {
        "ts": snapshot.get("generated_at"),
        "ts_local": snapshot.get("generated_at_local"),
        "summary": snapshot.get("summary", {}),
        "alerts": alert_result.get("counts", {}),
        "new_incident_ids": alert_result.get("new_incident_ids", []),
    }
    max_bytes = 10_000_000
    atomic_append_jsonl(path, entry, max_bytes=max_bytes)
    return path


def load_recent_history(config: dict, limit: int = 50) -> list[dict]:
    history_dir = BASE_DIR / config["paths"]["history_dir"]
    if not history_dir.exists():
        return []
    files = sorted(history_dir.glob("snapshots-*.jsonl"), reverse=True)
    items = []
    for p in files:
        try:
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            continue
        for line in reversed(lines):
            line = line.strip()
            if not line:
                continue
            try:
                import json

                items.append(json.loads(line))
            except Exception:
                continue
            if len(items) >= limit:
                return list(reversed(items))
    return list(reversed(items))
