from __future__ import annotations

from pathlib import Path

from engine.common import safe_cmd


def check_systemd_service(name: str) -> dict:
    r = safe_cmd(["systemctl", "is-active", name], timeout=10)
    status = r["stdout"].strip() or ("timeout" if r["timeout"] else "unknown")
    enabled = safe_cmd(["systemctl", "is-enabled", name], timeout=10)
    enabled_status = enabled["stdout"].strip() if enabled["ok"] or enabled["stdout"] else "unknown"
    return {
        "name": name,
        "type": "systemd",
        "active": status == "active",
        "status": status,
        "enabled": enabled_status,
        "ok": status == "active",
    }


def check_process(match: str) -> dict:
    # use pgrep -af for read-only process check
    r = safe_cmd(["pgrep", "-af", match], timeout=10)
    lines = [l for l in r["stdout"].splitlines() if l.strip() and "pgrep -af" not in l]
    return {
        "name": match,
        "type": "process",
        "active": len(lines) > 0,
        "status": "running" if lines else "not_running",
        "count": len(lines),
        "samples": [l[:200] for l in lines[:3]],
        "ok": len(lines) > 0,
    }


def check_horizon(project_path: str) -> dict:
    # prefer artisan horizon:status (safe/read-only) as antrax
    artisan = Path(project_path) / "artisan"
    result = {
        "name": "horizon",
        "type": "horizon",
        "active": False,
        "status": "unknown",
        "ok": False,
    }
    if artisan.exists():
        r = safe_cmd(["php", "artisan", "horizon:status"], timeout=20, cwd=project_path)
        out = (r["stdout"] or "").strip()
        err = (r["stderr"] or "").strip()
        combined = (out + "\n" + err).lower()
        if "running" in combined:
            result.update({"active": True, "status": "running", "ok": True, "detail": out.splitlines()[0][:200] if out else "running"})
        elif "paused" in combined:
            result.update({"active": True, "status": "paused", "ok": False, "detail": out.splitlines()[0][:200] if out else "paused"})
        elif "inactive" in combined or "not running" in combined:
            result.update({"active": False, "status": "inactive", "ok": False, "detail": out.splitlines()[0][:200] if out else "inactive"})
        else:
            # fallback to process
            proc = check_process("artisan horizon")
            result.update({"active": proc["active"], "status": proc["status"] if proc["active"] else "unknown", "ok": proc["active"], "detail": (out or err)[:200], "process": proc})
            return result
    else:
        proc = check_process("artisan horizon")
        result.update({"active": proc["active"], "status": proc["status"], "ok": proc["active"], "process": proc})
    # also include process count
    proc = check_process("artisan horizon")
    result["process_count"] = proc.get("count", 0)
    return result


def check_supervisor_programs(config: dict) -> list[dict]:
    sup = config.get("supervisor", {})
    if not sup.get("enabled", True):
        return []

    def _parse(stdout: str) -> list[dict]:
        programs_cfg = sup.get("programs", {})
        found = []
        seen = set()
        for line in (stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            # ignore permission/error noise
            low = line.lower()
            if low.startswith("error:") or "permission denied" in low or "traceback" in low:
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            name = parts[0]
            status = parts[1]
            # valid supervisor statuses are uppercase words
            if not status.isalpha():
                continue
            seen.add(name)
            meta = programs_cfg.get(name, {"required": False})
            required = bool(meta.get("required", False))
            ok = status.upper() == "RUNNING"
            item = {
                "name": name,
                "type": "supervisor",
                "status": status.lower(),
                "active": status.upper() == "RUNNING",
                "required": required,
                "ok": ok if required else True,
                "detail": " ".join(parts[2:])[:200],
            }
            if not required and not ok:
                item["note"] = meta.get("note", "programa opcional não está RUNNING")
            found.append(item)
        for name, meta in programs_cfg.items():
            if name in seen:
                continue
            found.append({
                "name": name,
                "type": "supervisor",
                "status": "not_found",
                "active": False,
                "required": bool(meta.get("required", False)),
                "ok": not bool(meta.get("required", False)),
                "detail": "não encontrado no supervisorctl status",
            })
        return found

    # try sudo -n first, then without sudo
    cmd = ["sudo", "-n", "supervisorctl", "status"] if sup.get("use_sudo", True) else ["supervisorctl", "status"]
    r = safe_cmd(cmd, timeout=15)
    # supervisorctl returns non-zero when any program is not RUNNING; still parse stdout
    if (not (r.get("stdout") or "").strip()) and sup.get("use_sudo", True):
        r2 = safe_cmd(["supervisorctl", "status"], timeout=15)
        if (r2.get("stdout") or "").strip():
            r = r2
    parsed = _parse(r.get("stdout") or "")
    # if we got only "not_found" entries and there was a permission error, return empty + note
    if parsed and all(p.get("status") == "not_found" for p in parsed):
        combined = ((r.get("stdout") or "") + "\n" + (r.get("stderr") or "")).lower()
        if "permission denied" in combined or "error" in combined:
            return [{"name": "supervisorctl", "type": "supervisor", "status": "permission_denied", "active": False, "required": False, "ok": True, "detail": "sem permissão para consultar supervisorctl"}]
    return parsed


def collect_services(config: dict) -> dict:
    services_cfg = config.get("services", {})
    results = []
    for name, meta in services_cfg.items():
        stype = meta.get("type", "systemd")
        required = bool(meta.get("required", True))
        if stype == "systemd":
            item = check_systemd_service(name)
            # if not found/inactive and optional, do not treat as failure
            if not required and item["status"] in ("not-found", "could not be found", "unknown", "inactive", "dead", "failed"):
                item["ok"] = True
                item["note"] = "optional service not active/installed"
                item["status_detail"] = item["status"]
                item["status"] = "optional_inactive"
                item["active"] = False
            elif item["status"] == "not-found" and required:
                item["ok"] = False
        elif stype == "process":
            item = check_process(meta.get("match", name))
            item["name"] = name
        elif stype == "horizon":
            item = check_horizon(config.get("project_path", "/home/antrax/index"))
        else:
            item = {"name": name, "type": stype, "ok": False, "status": "unknown_type"}
        item["required"] = required
        # normalize ok for absent optional
        if not required and item.get("status") == "absent":
            item["ok"] = True
        results.append(item)

    supervisor_programs = check_supervisor_programs(config)
    return {"services": results, "supervisor_programs": supervisor_programs}
