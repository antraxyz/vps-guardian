from __future__ import annotations

import os
from pathlib import Path


def _read_meminfo() -> dict:
    info = {}
    p = Path("/proc/meminfo")
    if not p.exists():
        return info
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            parts = v.strip().split()
            if parts:
                try:
                    val = int(parts[0])
                except Exception:
                    continue
                # kB
                info[k.strip()] = val * 1024
    return info


def collect_memory() -> dict:
    try:
        import psutil  # type: ignore

        vm = psutil.virtual_memory()
        sm = psutil.swap_memory()
        return {
            "ram": {
                "total_bytes": vm.total,
                "used_bytes": vm.used,
                "available_bytes": vm.available,
                "percent": vm.percent,
            },
            "swap": {
                "total_bytes": sm.total,
                "used_bytes": sm.used,
                "free_bytes": sm.free,
                "percent": sm.percent,
            },
            "source": "psutil",
        }
    except Exception:
        mi = _read_meminfo()
        total = mi.get("MemTotal", 0)
        available = mi.get("MemAvailable", mi.get("MemFree", 0))
        used = max(total - available, 0)
        swap_total = mi.get("SwapTotal", 0)
        swap_free = mi.get("SwapFree", 0)
        swap_used = max(swap_total - swap_free, 0)
        return {
            "ram": {
                "total_bytes": total,
                "used_bytes": used,
                "available_bytes": available,
                "percent": round((used / total) * 100, 2) if total else None,
            },
            "swap": {
                "total_bytes": swap_total,
                "used_bytes": swap_used,
                "free_bytes": swap_free,
                "percent": round((swap_used / swap_total) * 100, 2) if swap_total else None,
            },
            "source": "/proc/meminfo",
        }


def collect_load() -> dict:
    try:
        load1, load5, load15 = os.getloadavg()
    except Exception:
        load1 = load5 = load15 = None
    cpu_count = os.cpu_count() or 1
    return {
        "load1": load1,
        "load5": load5,
        "load15": load15,
        "cpu_count": cpu_count,
    }


def top_processes(limit: int = 5) -> dict:
    # read-only /proc scan; lightweight
    procs = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            cmdline = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            if not cmdline:
                comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
                cmdline = f"[{comm}]"
            stat = (entry / "stat").read_text(encoding="utf-8", errors="replace").split()
            # utime(13) stime(14) rss(23) - but cmd name may contain spaces; parse after last ')'
            raw = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            after = raw.rsplit(") ", 1)[1].split()
            # after[0]=state, after[11]=utime, after[12]=stime, after[21]=rss pages
            utime = int(after[11])
            stime = int(after[12])
            rss_pages = int(after[21])
            page_size = os.sysconf("SC_PAGE_SIZE")
            rss_bytes = rss_pages * page_size
            total_time = utime + stime
            procs.append({
                "pid": int(entry.name),
                "rss_bytes": rss_bytes,
                "cpu_ticks": total_time,
                "cmd": cmdline[:160],
            })
        except Exception:
            continue
    top_mem = sorted(procs, key=lambda x: x["rss_bytes"], reverse=True)[:limit]
    top_cpu = sorted(procs, key=lambda x: x["cpu_ticks"], reverse=True)[:limit]
    # remove cpu_ticks from output (not meaningful without interval) but keep ordering
    def slim(items):
        return [{"pid": p["pid"], "rss_bytes": p["rss_bytes"], "cmd": p["cmd"]} for p in items]
    return {"top_by_memory": slim(top_mem), "top_by_cpu_ticks": slim(top_cpu)}
