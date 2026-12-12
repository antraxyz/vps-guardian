from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.request import Request, urlopen

from engine.common import read_tail, redact, safe_cmd


def check_laravel(config: dict) -> dict:
    project = Path(config.get("project_path", "/home/antrax/index"))
    result = {"project_path": str(project), "exists": project.exists(), "ok": True, "checks": {}}

    # essential files
    essential = ["artisan", "composer.json", "public/index.php", "bootstrap/app.php"]
    files = {}
    for name in essential:
        p = project / name
        files[name] = {"exists": p.exists(), "readable": os_access(p)}
    result["checks"]["files"] = files
    if not all(v["exists"] for v in files.values()):
        result["ok"] = False

    # .env presence only
    env_path = project / ".env"
    result["checks"]["env"] = {"exists": env_path.exists(), "readable": os_access(env_path)}
    if not env_path.exists():
        result["ok"] = False

    # storage/logs
    log_dir = project / config.get("laravel", {}).get("log_dir", "storage/logs")
    result["checks"]["logs"] = scan_logs(log_dir, config)

    # failed jobs (read-only)
    result["checks"]["failed_jobs"] = check_failed_jobs(project, config)

    # horizon status
    result["checks"]["horizon"] = check_horizon_status(project, config)

    # HTTP
    if config.get("laravel", {}).get("check_http", True):
        result["checks"]["http"] = check_http(config.get("domain_url", "https://guiverso.org"))

    # overall
    errors = []
    if not result["checks"]["env"]["exists"]:
        errors.append("missing_.env")
    if not files.get("artisan", {}).get("exists"):
        errors.append("missing_artisan")
    http = result["checks"].get("http", {})
    if http and not http.get("ok"):
        errors.append("http_unhealthy")
    fj = result["checks"].get("failed_jobs", {})
    if isinstance(fj.get("count"), int) and fj["count"] > 0:
        errors.append("failed_jobs_present")
    hz = result["checks"].get("horizon", {})
    if hz and not hz.get("ok"):
        errors.append("horizon_not_running")
    result["issues"] = errors
    return result


def os_access(p: Path) -> bool:
    try:
        return p.exists() and os_path_readable(p)
    except Exception:
        return False


def os_path_readable(p: Path) -> bool:
    import os

    return os.access(str(p), os.R_OK)


def scan_logs(log_dir: Path, config: dict) -> dict:
    if not log_dir.exists():
        return {"exists": False, "files": [], "error_count": 0, "ok": False}
    max_bytes = int(config.get("laravel", {}).get("log_max_read_bytes", 200000))
    files = []
    total_errors = 0
    total_exceptions = 0
    patterns = []
    for p in sorted(log_dir.glob("*.log"), key=lambda x: x.stat().st_mtime, reverse=True)[:10]:
        try:
            st = p.stat()
            tail = read_tail(p, max_bytes=max_bytes)
            # count errors/exceptions
            errs = len(re.findall(r"\.(ERROR|CRITICAL|ALERT|EMERGENCY):", tail))
            excs = len(re.findall(r"Exception|ErrorException|Throwable", tail))
            # extract exception class names only (safe)
            ex_classes = re.findall(r"([A-Za-z_\\\\]+(?:Exception|Error))", tail)
            common = {}
            for c in ex_classes:
                short = c.split("\\")[-1]
                common[short] = common.get(short, 0) + 1
            top = sorted(common.items(), key=lambda x: x[1], reverse=True)[:5]
            total_errors += errs
            total_exceptions += excs
            files.append({
                "name": p.name,
                "size_bytes": st.st_size,
                "mtime": int(st.st_mtime),
                "recent_error_markers": errs,
                "recent_exception_markers": excs,
                "top_exception_classes": [{"name": k, "count": v} for k, v in top],
            })
        except Exception as e:
            files.append({"name": p.name, "error": redact(str(e), 200)})
    return {
        "exists": True,
        "files": files,
        "error_count": total_errors,
        "exception_marker_count": total_exceptions,
        "ok": True,
    }


def check_failed_jobs(project: Path, config: dict) -> dict:
    cmd = config.get("laravel", {}).get("queue_failed_command", ["php", "artisan", "queue:failed"])
    r = safe_cmd(cmd, timeout=20, cwd=str(project))
    out = r["stdout"].strip()
    if not r["ok"] and not out:
        # try without --json
        r2 = safe_cmd(["php", "artisan", "queue:failed"], timeout=20, cwd=str(project))
        out = r2["stdout"].strip()
        r = r2
    count = None
    sample = []
    if out:
        try:
            data = json.loads(out)
            if isinstance(data, list):
                count = len(data)
                for item in data[:5]:
                    if isinstance(item, dict):
                        sample.append({
                            "id": item.get("id"),
                            "queue": item.get("queue"),
                            "failed_at": item.get("failed_at"),
                        })
        except Exception:
            # parse text table roughly
            lines = [l for l in out.splitlines() if l.strip() and not l.startswith("+") and "ID" not in l]
            # heuristic: lines with | are rows
            rows = [l for l in lines if "|" in l]
            if rows:
                count = len(rows)
            elif "No failed jobs" in out:
                count = 0
    if count is None and "No failed jobs" in out:
        count = 0
    return {
        "ok": r["ok"] or "No failed jobs" in out,
        "count": count,
        "sample": sample,
        "note": "read-only check",
        "error": (r["stderr"][:200] if (r["stderr"] and count is None) else None),
    }


def check_horizon_status(project: Path, config: dict) -> dict:
    cmd = config.get("laravel", {}).get("horizon_status_command", ["php", "artisan", "horizon:status"])
    r = safe_cmd(cmd, timeout=20, cwd=str(project))
    out = (r["stdout"] or "").strip()
    err = (r["stderr"] or "").strip()
    combined = (out + " " + err).lower()
    status = "unknown"
    ok = False
    if "running" in combined:
        status = "running"
        ok = True
    elif "paused" in combined:
        status = "paused"
    elif "inactive" in combined:
        status = "inactive"
    return {"ok": ok, "status": status, "detail": redact((out or err)[:200])}


def check_http(url: str) -> dict:
    try:
        req = Request(url, method="GET", headers={"User-Agent": "VPS-Guardian/1.0"})
        with urlopen(req, timeout=15) as resp:
            body = resp.read(1024)  # small read
            return {
                "ok": 200 <= resp.status < 400,
                "status_code": resp.status,
                "url": url,
                "body_bytes_sample": len(body),
            }
    except Exception as e:
        return {"ok": False, "url": url, "error": redact(str(e), 300)}
