from __future__ import annotations

from engine.common import safe_cmd


def _parse_info(text: str) -> dict:
    data = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            data[k.strip()] = v.strip()
    return data


def collect_redis(config: dict) -> dict:
    cli = config.get("redis", {}).get("cli", "redis-cli")
    ping = safe_cmd([cli, "ping"], timeout=10)
    result = {
        "available": ping["ok"] and ping["stdout"].strip() == "PONG",
        "ping": ping["stdout"].strip() or ping["stderr"].strip()[:200],
    }
    if not result["available"]:
        result["ok"] = False
        return result

    info = safe_cmd([cli, "info", "memory", "clients", "stats", "keyspace"], timeout=10)
    parsed = _parse_info(info["stdout"]) if info["ok"] else {}

    def to_int(v):
        try:
            return int(float(v))
        except Exception:
            return None

    result.update({
        "ok": True,
        "used_memory_bytes": to_int(parsed.get("used_memory")),
        "used_memory_human": parsed.get("used_memory_human"),
        "used_memory_peak_human": parsed.get("used_memory_peak_human"),
        "maxmemory_bytes": to_int(parsed.get("maxmemory")),
        "connected_clients": to_int(parsed.get("connected_clients")),
        "blocked_clients": to_int(parsed.get("blocked_clients")),
        "instantaneous_ops_per_sec": to_int(parsed.get("instantaneous_ops_per_sec")),
        "rejected_connections": to_int(parsed.get("rejected_connections")),
        "expired_keys": to_int(parsed.get("expired_keys")),
        "evicted_keys": to_int(parsed.get("evicted_keys")),
        "keyspace": {k: v for k, v in parsed.items() if k.startswith("db")},
    })

    # queue lengths (read-only LLEN)
    queues = {}
    for q in config.get("redis", {}).get("queues", []):
        # Laravel stores queues as queues:<name> or lists with prefix; try common names
        candidates = [f"queues:{q}", q]
        length = None
        used_name = None
        for name in candidates:
            r = safe_cmd([cli, "LLEN", name], timeout=5)
            if r["ok"]:
                try:
                    length = int(r["stdout"].strip())
                    used_name = name
                    break
                except Exception:
                    continue
        queues[q] = {"name": used_name or f"queues:{q}", "length": length}
    result["queues"] = queues

    # also check failed jobs key patterns safely (no scan loop, just common keys)
    failed = safe_cmd([cli, "LLEN", "queues:failed"], timeout=5)
    if failed["ok"]:
        try:
            result["queues_failed_list_len"] = int(failed["stdout"].strip())
        except Exception:
            pass

    return result
