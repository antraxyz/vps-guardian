from __future__ import annotations

import hashlib
from typing import Any

from engine.common import BASE_DIR, atomic_write_json, load_json, now_iso


SEVERITY_ORDER = {"INFO": 0, "WARNING": 1, "CRITICAL": 2}


def _fid(category: str, key: str) -> str:
    raw = f"{category}:{key}".encode("utf-8")
    return hashlib.sha1(raw).hexdigest()[:16]


def _incident(fid: str, category: str, severity: str, title: str, evidence: dict, recommendation: str) -> dict:
    return {
        "id": fid,
        "category": category,
        "severity": severity,
        "title": title,
        "evidence": evidence,
        "recommendation": recommendation,
        "detected_at": now_iso(),
        "last_seen_at": now_iso(),
        "status": "open",
    }


def evaluate(snapshot: dict, thresholds: dict, config: dict) -> dict:
    state_path = BASE_DIR / config["paths"]["incidents_file"]
    state = load_json(state_path, default={"incidents": {}, "updated_at": None})
    incidents: dict[str, dict] = state.get("incidents", {})
    active_ids = set()
    new_ids = []

    def upsert(inc: dict):
        fid = inc["id"]
        active_ids.add(fid)
        if fid in incidents:
            existing = incidents[fid]
            existing["last_seen_at"] = now_iso()
            existing["status"] = "open"
            existing["evidence"] = inc["evidence"]
            existing["severity"] = inc["severity"]
            existing["recommendation"] = inc["recommendation"]
            existing["title"] = inc["title"]
            # keep detected_at
        else:
            incidents[fid] = inc
            new_ids.append(fid)

    # CPU/load
    load = snapshot.get("load", {})
    cpu_count = load.get("cpu_count") or 1
    load1 = load.get("load1")
    if isinstance(load1, (int, float)):
        w = thresholds["cpu"]["load1_warning"] * cpu_count
        c = thresholds["cpu"]["load1_critical"] * cpu_count
        if load1 >= c:
            upsert(_incident(_fid("cpu", "load1_high"), "cpu", "CRITICAL", "Load average alto (1m)",
                              {"load1": load1, "load5": load.get("load5"), "cpu_count": cpu_count, "threshold": c},
                              "Identificar processos consumidores e avaliar carga/horizontes de workers."))
        elif load1 >= w:
            upsert(_incident(_fid("cpu", "load1_high"), "cpu", "WARNING", "Load average elevado (1m)",
                              {"load1": load1, "load5": load.get("load5"), "cpu_count": cpu_count, "threshold": w},
                              "Observar tendência e processos com maior CPU."))

    # Memory
    ram = snapshot.get("memory", {}).get("ram", {})
    ram_pct = ram.get("percent")
    avail_mb = (ram.get("available_bytes") or 0) / 1024 / 1024
    if isinstance(ram_pct, (int, float)):
        if ram_pct >= thresholds["memory"]["ram_percent_critical"] or avail_mb <= thresholds["memory"]["available_mb_critical"]:
            upsert(_incident(_fid("memory", "ram_high"), "memory", "CRITICAL", "Uso de RAM crítico",
                              {"ram_percent": ram_pct, "available_mb": round(avail_mb, 1), "total_bytes": ram.get("total_bytes")},
                              "Verificar processos com maior RSS, vazamentos e configuração de workers/PHP-FPM."))
        elif ram_pct >= thresholds["memory"]["ram_percent_warning"] or avail_mb <= thresholds["memory"]["available_mb_warning"]:
            upsert(_incident(_fid("memory", "ram_high"), "memory", "WARNING", "Uso de RAM elevado",
                              {"ram_percent": ram_pct, "available_mb": round(avail_mb, 1), "total_bytes": ram.get("total_bytes")},
                              "Monitorar tendência e revisar processos consumidores."))

    swap = snapshot.get("memory", {}).get("swap", {})
    swap_pct = swap.get("percent")
    if isinstance(swap_pct, (int, float)) and (swap.get("total_bytes") or 0) > 0:
        if swap_pct >= thresholds["memory"]["swap_percent_critical"]:
            upsert(_incident(_fid("memory", "swap_high"), "memory", "CRITICAL", "Uso de swap crítico",
                              {"swap_percent": swap_pct, "used_bytes": swap.get("used_bytes")},
                              "Pressão de memória provável; reduzir carga ou ajustar serviços."))
        elif swap_pct >= thresholds["memory"]["swap_percent_warning"]:
            upsert(_incident(_fid("memory", "swap_high"), "memory", "WARNING", "Uso de swap elevado",
                              {"swap_percent": swap_pct, "used_bytes": swap.get("used_bytes")},
                              "Investigar pressão de memória e processos."))

    # Disk
    for d in snapshot.get("disk", {}).get("disks", []):
        mount = d.get("mount", "unknown")
        pct = d.get("percent")
        if isinstance(pct, (int, float)):
            if pct >= thresholds["disk"]["usage_percent_critical"]:
                upsert(_incident(_fid("disk", f"usage:{mount}"), "disk", "CRITICAL", f"Disco quase cheio: {mount}",
                                  {"mount": mount, "percent": pct, "free_bytes": d.get("free_bytes"), "device": d.get("device")},
                                  "Identificar diretórios grandes e limpar/logrotate com segurança (ação manual)."))
            elif pct >= thresholds["disk"]["usage_percent_warning"]:
                upsert(_incident(_fid("disk", f"usage:{mount}"), "disk", "WARNING", f"Uso de disco elevado: {mount}",
                                  {"mount": mount, "percent": pct, "free_bytes": d.get("free_bytes"), "device": d.get("device")},
                                  "Verificar crescimento de logs/uploads/backups."))
        ipct = d.get("inodes_percent")
        if isinstance(ipct, (int, float)):
            if ipct >= thresholds["disk"]["inode_percent_critical"]:
                upsert(_incident(_fid("disk", f"inodes:{mount}"), "disk", "CRITICAL", f"Inodes críticos: {mount}",
                                  {"mount": mount, "inodes_percent": ipct, "inodes_free": d.get("inodes_free")},
                                  "Muitos arquivos pequenos; localizar diretórios com excesso."))
            elif ipct >= thresholds["disk"]["inode_percent_warning"]:
                upsert(_incident(_fid("disk", f"inodes:{mount}"), "disk", "WARNING", f"Inodes elevados: {mount}",
                                  {"mount": mount, "inodes_percent": ipct, "inodes_free": d.get("inodes_free")},
                                  "Monitorar crescimento de arquivos."))

    # Services
    for s in snapshot.get("services", {}).get("services", []):
        name = s.get("name")
        required = s.get("required", True)
        status = s.get("status")
        ok = s.get("ok")
        if not required and status == "absent":
            continue
        if required and not ok:
            upsert(_incident(_fid("service", name), "service", "CRITICAL", f"Serviço indisponível: {name}",
                              {"name": name, "status": status, "type": s.get("type")},
                              f"Verificar logs do serviço {name} e dependências; reinício apenas manual se apropriado."))
        elif not required and not ok:
            upsert(_incident(_fid("service", name), "service", "WARNING", f"Serviço opcional com problema: {name}",
                              {"name": name, "status": status, "type": s.get("type")},
                              f"Validar se {name} é necessário neste servidor."))

    # Supervisor programs (only alert when required or explicitly configured)
    for p in snapshot.get("services", {}).get("supervisor_programs", []):
        name = p.get("name")
        required = p.get("required", False)
        ok = p.get("ok", True)
        status = p.get("status")
        if required and not ok:
            upsert(_incident(_fid("supervisor", name), "service", "CRITICAL", f"Programa supervisor indisponível: {name}",
                              {"name": name, "status": status, "detail": p.get("detail")},
                              f"Verificar supervisorctl status/logs do programa {name}; reinício apenas manual se apropriado."))
        # optional programs: no incident by default (visible in report/status only)

    # Redis
    redis = snapshot.get("redis", {})
    if not redis.get("ok"):
        upsert(_incident(_fid("redis", "unavailable"), "redis", "CRITICAL", "Redis indisponível",
                          {"ping": redis.get("ping"), "error": redis.get("stderr")},
                          "Verificar serviço redis-server e conectividade local."))
    else:
        um = redis.get("used_memory_bytes")
        if isinstance(um, int):
            umb = um / 1024 / 1024
            if umb >= thresholds["redis"]["used_memory_mb_critical"]:
                upsert(_incident(_fid("redis", "memory"), "redis", "CRITICAL", "Uso de memória Redis crítico",
                                  {"used_memory_mb": round(umb, 1)}, "Revisar chaves/filas e limites de memória."))
            elif umb >= thresholds["redis"]["used_memory_mb_warning"]:
                upsert(_incident(_fid("redis", "memory"), "redis", "WARNING", "Uso de memória Redis elevado",
                                  {"used_memory_mb": round(umb, 1)}, "Monitorar crescimento de memória/filas."))

    # Laravel / Horizon / failed jobs
    laravel = snapshot.get("laravel", {})
    hz = laravel.get("checks", {}).get("horizon", {})
    if hz and not hz.get("ok"):
        upsert(_incident(_fid("laravel", "horizon"), "laravel", "CRITICAL", "Horizon não está rodando",
                          {"status": hz.get("status"), "detail": hz.get("detail")},
                          "Verificar supervisor/horizon e logs; reinício manual se necessário."))

    http = laravel.get("checks", {}).get("http", {})
    if http and not http.get("ok"):
        upsert(_incident(_fid("laravel", "http"), "laravel", "CRITICAL", "Domínio principal com falha HTTP",
                          {"url": http.get("url"), "status_code": http.get("status_code"), "error": http.get("error")},
                          "Verificar Apache/PHP-FPM, DNS/Cloudflare e logs da aplicação."))

    fj = laravel.get("checks", {}).get("failed_jobs", {})
    fj_count = fj.get("count")
    if isinstance(fj_count, int):
        if fj_count >= thresholds["laravel"]["failed_jobs_critical"]:
            upsert(_incident(_fid("laravel", "failed_jobs"), "laravel", "CRITICAL", "Muitos jobs falhos",
                              {"failed_jobs": fj_count, "sample": fj.get("sample", [])},
                              "Inspecionar falhas recorrentes e causa raiz antes de reprocessar."))
        elif fj_count >= thresholds["laravel"]["failed_jobs_warning"]:
            upsert(_incident(_fid("laravel", "failed_jobs"), "laravel", "WARNING", "Jobs falhos detectados",
                              {"failed_jobs": fj_count, "sample": fj.get("sample", [])},
                              "Revisar jobs falhos e corrigir causa."))

    logs = laravel.get("checks", {}).get("logs", {})
    err_count = logs.get("error_count")
    if isinstance(err_count, int):
        if err_count >= thresholds["laravel"]["error_count_critical"]:
            upsert(_incident(_fid("laravel", "log_errors"), "laravel", "CRITICAL", "Erros recentes elevados nos logs Laravel",
                              {"error_count": err_count, "files": [f.get("name") for f in logs.get("files", [])[:5]]},
                              "Analisar exceções recorrentes e correlacionar com deploy/fila/DB."))
        elif err_count >= thresholds["laravel"]["error_count_warning"]:
            upsert(_incident(_fid("laravel", "log_errors"), "laravel", "WARNING", "Erros recentes nos logs Laravel",
                              {"error_count": err_count, "files": [f.get("name") for f in logs.get("files", [])[:5]]},
                              "Monitorar recorrência e investigar exceções."))

    # Backups
    backups = snapshot.get("backups", {})
    latest = backups.get("latest")
    if not latest:
        upsert(_incident(_fid("backup", "missing"), "backup", "CRITICAL", "Nenhum backup encontrado",
                          {"scanned_paths": backups.get("scanned_paths", [])},
                          "Confirmar rotina de backup existente e destino; restaurar agendamento se necessário."))
    else:
        age = latest.get("age_hours")
        if isinstance(age, (int, float)):
            if age >= thresholds["backups"]["max_age_hours_critical"]:
                upsert(_incident(_fid("backup", "stale"), "backup", "CRITICAL", "Backup desatualizado",
                                  {"latest": latest}, "Verificar execução da rotina de backup e espaço/disponibilidade."))
            elif age >= thresholds["backups"]["max_age_hours_warning"]:
                upsert(_incident(_fid("backup", "stale"), "backup", "WARNING", "Backup antigo",
                                  {"latest": latest}, "Confirmar se o backup recente rodou."))

    # resolve incidents no longer active
    resolved = []
    for fid, inc in list(incidents.items()):
        if fid not in active_ids and inc.get("status") == "open":
            inc["status"] = "resolved"
            inc["resolved_at"] = now_iso()
            resolved.append(fid)

    state = {"updated_at": now_iso(), "incidents": incidents}
    atomic_write_json(state_path, state)

    open_incidents = [i for i in incidents.values() if i.get("status") == "open"]
    open_incidents.sort(key=lambda x: (SEVERITY_ORDER.get(x.get("severity"), 0), x.get("last_seen_at", "")), reverse=True)
    return {
        "open_incidents": open_incidents,
        "new_incident_ids": new_ids,
        "resolved_ids": resolved,
        "counts": {
            "open": len(open_incidents),
            "new": len(new_ids),
            "resolved": len(resolved),
            "critical": sum(1 for i in open_incidents if i.get("severity") == "CRITICAL"),
            "warning": sum(1 for i in open_incidents if i.get("severity") == "WARNING"),
        },
    }
