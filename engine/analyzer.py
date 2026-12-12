from __future__ import annotations

import json
import os
import time
from pathlib import Path

from engine.common import BASE_DIR, atomic_write_json, load_json, now_iso, redact, safe_cmd


def _lock_path(config: dict) -> Path:
    return BASE_DIR / config["paths"]["data_dir"] / "state" / "analyze.lock"


def _acquire_lock(config: dict, stale_seconds: int = 300) -> bool:
    p = _lock_path(config)
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        if p.exists():
            age = time.time() - p.stat().st_mtime
            if age < stale_seconds:
                return False
            p.unlink(missing_ok=True)
        fd = os.open(str(p), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        with os.fdopen(fd, "w") as f:
            f.write(str(os.getpid()))
        return True
    except Exception:
        return False


def _release_lock(config: dict) -> None:
    try:
        _lock_path(config).unlink(missing_ok=True)
    except Exception:
        pass


def should_analyze(alert_result: dict, config: dict, force: bool = False, reason: str = "") -> tuple[bool, str]:
    if force:
        return True, reason or "manual"
    counts = alert_result.get("counts", {})
    new_ids = alert_result.get("new_incident_ids", [])
    if counts.get("critical", 0) > 0 and new_ids:
        pass  # eligible
    elif new_ids:
        pass  # eligible
    elif reason == "daily":
        pass
    else:
        return False, "no_new_incidents"

    state_path = BASE_DIR / config["paths"]["analysis_state_file"]
    state = load_json(state_path, default={})
    last = state.get("last_analysis_at_epoch")
    cooldown = int(config.get("opencode", {}).get("cooldown_minutes", 30)) * 60
    if last and (time.time() - float(last)) < cooldown and reason != "daily":
        # but allow if there is a new critical incident
        if counts.get("critical", 0) > 0 and new_ids:
            return True, "critical_new_incident"
        return False, "cooldown"
    # dedupe by incident fingerprint set
    last_fp = set(state.get("last_incident_ids", []))
    cur_fp = set([i["id"] for i in alert_result.get("open_incidents", [])])
    if reason != "daily" and cur_fp and cur_fp == last_fp and not new_ids:
        return False, "same_incidents"
    return True, reason or "new_incidents"


def build_prompt(snapshot: dict, alert_result: dict, config: dict, mode: str = "incident") -> str:
    # compact, redacted payload
    summary = snapshot.get("summary", {})
    incidents = alert_result.get("open_incidents", [])[:10]
    payload = {
        "host": snapshot.get("host", {}).get("hostname"),
        "domain": config.get("domain"),
        "time": snapshot.get("generated_at_local"),
        "summary": summary,
        "load": snapshot.get("load"),
        "memory": snapshot.get("memory"),
        "disk": [{"mount": d.get("mount"), "percent": d.get("percent"), "free_bytes": d.get("free_bytes"), "inodes_percent": d.get("inodes_percent")} for d in snapshot.get("disk", {}).get("disks", [])],
        "services": [{"name": s.get("name"), "status": s.get("status"), "ok": s.get("ok"), "required": s.get("required")} for s in snapshot.get("services", {}).get("services", [])],
        "laravel": {
            "horizon": snapshot.get("laravel", {}).get("checks", {}).get("horizon"),
            "http": snapshot.get("laravel", {}).get("checks", {}).get("http"),
            "failed_jobs": snapshot.get("laravel", {}).get("checks", {}).get("failed_jobs"),
            "log_error_count": snapshot.get("laravel", {}).get("checks", {}).get("logs", {}).get("error_count"),
            "top_exceptions": [f.get("top_exception_classes", []) for f in snapshot.get("laravel", {}).get("checks", {}).get("logs", {}).get("files", [])[:3]],
        },
        "redis": {"ok": snapshot.get("redis", {}).get("ok"), "used_memory_human": snapshot.get("redis", {}).get("used_memory_human"), "connected_clients": snapshot.get("redis", {}).get("connected_clients"), "queues": snapshot.get("redis", {}).get("queues", {})},
        "backups": {"ok": snapshot.get("backups", {}).get("ok"), "latest": snapshot.get("backups", {}).get("latest")},
        "open_incidents": [{"id": i.get("id"), "severity": i.get("severity"), "title": i.get("title"), "evidence": i.get("evidence"), "recommendation": i.get("recommendation")} for i in incidents],
    }
    text = json.dumps(payload, ensure_ascii=False)
    text = redact(text, 12000)

    prompt_file = BASE_DIR / "prompts" / ("infrastructure_audit.md" if mode == "daily" else "incident_analysis.md")
    instruction = ""
    if prompt_file.exists():
        instruction = prompt_file.read_text(encoding="utf-8").strip()
    else:
        instruction = "Você é o VPS Guardian. Responda SOMENTE em JSON válido com summary, severity, probable_causes, recommendations, safe_actions_only."

    return f"""{instruction}

Dados:
{text}
"""


def run_opencode(prompt: str, config: dict, title: str = "VPS Guardian analysis") -> dict:
    oc = config.get("opencode", {})
    cmd = list(oc.get("command", ["opencode", "run", "--server", "http://127.0.0.1:4096", "--format", "json", "--auto", "--archived"]))
    cmd += ["--title", title, prompt]
    timeout = int(oc.get("timeout_seconds", 120))
    r = safe_cmd(cmd, timeout=timeout)
    parsed = {"ok": r["ok"], "timeout": r["timeout"], "returncode": r["returncode"]}
    # parse JSON event stream
    texts = []
    for line in (r["stdout"] or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        if ev.get("type") == "text":
            part = ev.get("part", {})
            if isinstance(part, dict) and part.get("text"):
                texts.append(part["text"])
        elif ev.get("type") == "error":
            parsed["error"] = ev.get("error")
    combined = "\n".join(texts).strip()
    parsed["text"] = redact(combined, 8000)
    parsed["stderr"] = r.get("stderr", "")
    # try to extract JSON object from text
    parsed["analysis"] = extract_json_object(combined)
    return parsed


def extract_json_object(text: str) -> dict | None:
    if not text:
        return None
    # find first {...}
    m = re_search_json(text)
    if not m:
        return None
    try:
        return json.loads(m)
    except Exception:
        return None


def re_search_json(text: str) -> str | None:
    import re

    # try fenced block
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if m:
        return m.group(1)
    # try raw object
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        return text[start:end+1]
    return None


def analyze(snapshot: dict, alert_result: dict, config: dict, force: bool = False, reason: str = "") -> dict:
    ok, why = should_analyze(alert_result, config, force=force, reason=reason)
    if not ok:
        return {"ran": False, "reason": why}

    if not config.get("opencode", {}).get("enabled", True):
        return {"ran": False, "reason": "opencode_disabled"}

    if not _acquire_lock(config):
        return {"ran": False, "reason": "lock_busy"}

    try:
        mode = "daily" if reason == "daily" else "incident"
        prompt = build_prompt(snapshot, alert_result, config, mode=mode)
        title = f"VPS Guardian {mode} {now_iso()[:19]}"
        result = run_opencode(prompt, config, title=title)
        # save state
        state_path = BASE_DIR / config["paths"]["analysis_state_file"]
        state = load_json(state_path, default={})
        state["last_analysis_at"] = now_iso()
        state["last_analysis_at_epoch"] = time.time()
        state["last_reason"] = why
        state["last_incident_ids"] = [i["id"] for i in alert_result.get("open_incidents", [])]
        state["last_result_ok"] = result.get("ok")
        state["last_title"] = title
        atomic_write_json(state_path, state)

        # save raw analysis report
        out = {
            "ran": True,
            "reason": why,
            "mode": mode,
            "at": now_iso(),
            "result": result,
        }
        report_path = BASE_DIR / "reports" / "incidents" / f"analysis-{now_iso().replace(':','-')}.json"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_json(report_path, out)
        return out
    finally:
        _release_lock(config)
