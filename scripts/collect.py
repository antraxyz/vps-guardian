from __future__ import annotations

import json
import platform
import socket
from pathlib import Path

from engine.common import BASE_DIR, atomic_write_json, load_config, load_thresholds, local_now_iso, now_iso, safe_cmd
from scripts.check_backups import collect_backups
from scripts.check_disk import collect_disks, largest_dirs
from scripts.check_laravel import check_laravel
from scripts.check_memory import collect_load, collect_memory, top_processes
from scripts.check_redis import collect_redis
from scripts.check_services import collect_services


def collect_network(config: dict) -> dict:
    result = {"ok": True, "checks": []}
    # localhost connectivity
    for host in config.get("network", {}).get("check_hosts", ["127.0.0.1"]):
        try:
            # simple DNS/resolve/connect test
            socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            result["checks"].append({"host": host, "resolve": True})
        except Exception as e:
            result["checks"].append({"host": host, "resolve": False, "error": str(e)[:200]})
            if host in ("127.0.0.1", "1.1.1.1"):
                result["ok"] = False

    # port listening checks (local)
    ports = []
    ss = safe_cmd(["ss", "-ltn"], timeout=10)
    ss_out = ss["stdout"] if ss["ok"] else ""
    for port in config.get("network", {}).get("check_ports", []):
        listening = (f":{port} " in ss_out) or (f":{port}\n" in ss_out) or ss_out.endswith(f":{port}")
        ports.append({"port": port, "listening": bool(listening)})
    result["ports"] = ports
    return result


def collect_all(config: dict | None = None, thresholds: dict | None = None) -> dict:
    config = config or load_config()
    thresholds = thresholds or load_thresholds()
    snapshot = {
        "generated_at": now_iso(),
        "generated_at_local": local_now_iso(config.get("timezone")),
        "host": {
            "hostname": socket.gethostname(),
            "platform": platform.platform(),
            "python": platform.python_version(),
        },
    }

    # infra
    snapshot["load"] = collect_load()
    snapshot["memory"] = collect_memory()
    snapshot["disk"] = collect_disks(thresholds.get("disk", {}).get("watch_paths"))
    # large dirs (limited) - only /home to avoid slow scans on /
    large = {}
    for wp in [p for p in thresholds.get("disk", {}).get("watch_paths", ["/home"]) if p not in ("/",)]:
        if Path(wp).exists():
            large[wp] = largest_dirs(wp, max_depth=1, limit=5)
    # also add project dir size quickly
    proj = config.get("project_path")
    if proj and Path(proj).exists():
        large[proj] = largest_dirs(proj, max_depth=1, limit=5)
    snapshot["disk"]["largest_dirs"] = large
    snapshot["processes"] = top_processes(limit=7)
    snapshot["services"] = collect_services(config)
    snapshot["network"] = collect_network(config)

    # app
    snapshot["laravel"] = check_laravel(config)
    snapshot["redis"] = collect_redis(config)
    snapshot["backups"] = collect_backups(config)

    # quick summary
    snapshot["summary"] = build_summary(snapshot)
    return snapshot


def build_summary(snapshot: dict) -> dict:
    services = snapshot.get("services", {}).get("services", [])
    down = [s["name"] for s in services if s.get("required") and not s.get("ok")]
    ram = snapshot.get("memory", {}).get("ram", {}).get("percent")
    swap = snapshot.get("memory", {}).get("swap", {}).get("percent")
    disks = snapshot.get("disk", {}).get("disks", [])
    worst_disk = None
    for d in disks:
        p = d.get("percent")
        if p is None:
            continue
        if worst_disk is None or p > worst_disk:
            worst_disk = p
    return {
        "services_down": down,
        "ram_percent": ram,
        "swap_percent": swap,
        "worst_disk_percent": worst_disk,
        "horizon_ok": snapshot.get("laravel", {}).get("checks", {}).get("horizon", {}).get("ok"),
        "http_ok": snapshot.get("laravel", {}).get("checks", {}).get("http", {}).get("ok"),
        "redis_ok": snapshot.get("redis", {}).get("ok"),
        "backup_found": snapshot.get("backups", {}).get("ok"),
    }


def save_snapshot(snapshot: dict, config: dict | None = None) -> Path:
    config = config or load_config()
    path = BASE_DIR / config["paths"]["state_file"]
    atomic_write_json(path, snapshot)
    return path


def run_collect(save: bool = True) -> dict:
    config = load_config()
    thresholds = load_thresholds()
    snapshot = collect_all(config, thresholds)
    if save:
        save_snapshot(snapshot, config)
    return snapshot


if __name__ == "__main__":
    snap = run_collect(save=True)
    print(json.dumps(snap["summary"], ensure_ascii=False, indent=2))
