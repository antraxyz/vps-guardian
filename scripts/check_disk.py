from __future__ import annotations

import os
import shutil
from pathlib import Path


def collect_disks(watch_paths: list[str] | None = None) -> dict:
    watch_paths = watch_paths or ["/", "/home"]
    disks = []
    seen = set()
    # partitions from /proc/mounts
    mounts = []
    try:
        for line in Path("/proc/mounts").read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            dev, mnt, fstype = parts[0], parts[1], parts[2]
            if fstype in ("tmpfs", "devtmpfs", "squashfs", "overlay", "proc", "sysfs", "cgroup", "cgroup2", "pstore", "securityfs", "autofs", "mqueue", "hugetlbfs", "debugfs", "tracefs", "configfs", "fusectl", "nsfs"):
                continue
            if not dev.startswith("/"):
                continue
            mounts.append((dev, mnt, fstype))
    except Exception:
        mounts = [("unknown", "/", "unknown")]

    # ensure watched paths included
    for wp in watch_paths:
        if not any(mnt == wp for _, mnt, _ in mounts):
            mounts.append(("watch", wp, "unknown"))

    for dev, mnt, fstype in mounts:
        key = (dev, mnt)
        if key in seen:
            continue
        seen.add(key)
        try:
            usage = shutil.disk_usage(mnt)
            st = os.statvfs(mnt)
            inodes_total = st.f_files
            inodes_free = st.f_ffree
            inodes_used = inodes_total - inodes_free
            disks.append({
                "device": dev,
                "mount": mnt,
                "fstype": fstype,
                "total_bytes": usage.total,
                "used_bytes": usage.used,
                "free_bytes": usage.free,
                "percent": round((usage.used / usage.total) * 100, 2) if usage.total else None,
                "inodes_total": inodes_total,
                "inodes_used": inodes_used,
                "inodes_free": inodes_free,
                "inodes_percent": round((inodes_used / inodes_total) * 100, 2) if inodes_total else None,
            })
        except Exception as e:
            disks.append({"device": dev, "mount": mnt, "fstype": fstype, "error": str(e)})

    return {"disks": disks}


def largest_dirs(base: str, max_depth: int = 2, limit: int = 8) -> list[dict]:
    # lightweight estimate: du -x -d depth
    import subprocess

    try:
        proc = subprocess.run(
            ["du", "-x", "-d", str(max_depth), "-k", base],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if proc.returncode != 0:
            return []
        rows = []
        for line in proc.stdout.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) != 2:
                continue
            try:
                kb = int(parts[0])
            except Exception:
                continue
            rows.append({"path": parts[1], "size_bytes": kb * 1024})
        rows.sort(key=lambda x: x["size_bytes"], reverse=True)
        return rows[:limit]
    except Exception:
        return []
