from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parents[1]


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def now_iso() -> str:
    return now_utc().isoformat()


def local_now_iso(tz_name: str | None = None) -> str:
    try:
        if tz_name:
            from zoneinfo import ZoneInfo

            return datetime.now(ZoneInfo(tz_name)).isoformat()
    except Exception:
        pass
    return datetime.now().astimezone().isoformat()


def load_json(path: Path, default: Any = None) -> Any:
    try:
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return default
    except Exception:
        return default


def atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except Exception:
                pass


def atomic_append_jsonl(path: Path, data: Any, max_bytes: int = 5_000_000) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(data, ensure_ascii=False)
    with path.open("a", encoding="utf-8") as f:
        f.write(line + "\n")
    try:
        if path.stat().st_size > max_bytes:
            rotate_file(path, keep=3)
    except Exception:
        pass


def rotate_file(path: Path, keep: int = 3) -> None:
    if not path.exists():
        return
    for i in range(keep, 0, -1):
        src = path.with_suffix(path.suffix + f".{i}")
        dst = path.with_suffix(path.suffix + f".{i+1}")
        if src.exists():
            if i == keep:
                src.unlink(missing_ok=True)
            else:
                src.replace(dst)
    rotated = path.with_suffix(path.suffix + ".1")
    path.replace(rotated)
    path.touch()


def ensure_dirs(config: dict) -> None:
    for key in ["data_dir", "history_dir", "reports_dir", "logs_dir"]:
        p = BASE_DIR / config["paths"][key]
        p.mkdir(parents=True, exist_ok=True)
    (BASE_DIR / "reports" / "daily").mkdir(parents=True, exist_ok=True)
    (BASE_DIR / "reports" / "incidents").mkdir(parents=True, exist_ok=True)
    (BASE_DIR / "data" / "state").mkdir(parents=True, exist_ok=True)
    (BASE_DIR / "data" / "history").mkdir(parents=True, exist_ok=True)


def get_logger(config: dict) -> logging.Logger:
    logger = logging.getLogger("vps-guardian")
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    log_path = BASE_DIR / config["paths"]["log_file"]
    log_path.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(log_path, encoding="utf-8")
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    handler.setFormatter(fmt)
    logger.addHandler(handler)
    sh = logging.StreamHandler()
    sh.setFormatter(fmt)
    logger.addHandler(sh)
    # simple size-based rotation
    try:
        if log_path.stat().st_size > 2_000_000:
            rotate_file(log_path, keep=3)
    except Exception:
        pass
    return logger


SECRET_PATTERNS = [
    re.compile(r"(?i)(password\s*[:=]\s*)([^\s\"',]+)"),
    re.compile(r"(?i)(secret\s*[:=]\s*)([^\s\"',]+)"),
    re.compile(r"(?i)(token\s*[:=]\s*)([^\s\"',]+)"),
    re.compile(r"(?i)(api[_-]?key\s*[:=]\s*)([^\s\"',]+)"),
    re.compile(r"(?i)(OPENCODE_SERVER_PASSWORD\s*=\s*)([^\s]+)"),
    re.compile(r"(?i)(DB_PASSWORD\s*=\s*)([^\s]+)"),
    re.compile(r"(?i)(REDIS_PASSWORD\s*=\s*)([^\s]+)"),
    re.compile(r"(?i)(APP_KEY\s*=\s*)([^\s]+)"),
    re.compile(r"(?i)(MAIL_PASSWORD\s*=\s*)([^\s]+)"),
    re.compile(r"(?i)(AWS_SECRET_ACCESS_KEY\s*=\s*)([^\s]+)"),
]


def redact(text: str | None, max_len: int | None = None) -> str:
    if text is None:
        return ""
    out = str(text)
    for pat in SECRET_PATTERNS:
        out = pat.sub(r"\1[REDACTED]", out)
    # redact long key-like blobs
    out = re.sub(r"(?i)(bearer\s+)[a-z0-9\-._~+/]+=*", r"\1[REDACTED]", out)
    if max_len and len(out) > max_len:
        out = out[:max_len] + "...[truncated]"
    return out


def safe_cmd(cmd: list[str] | str, timeout: int = 15, cwd: str | None = None, env: dict | None = None, shell: bool = False) -> dict:
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            shell=shell,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": redact(proc.stdout, 8000),
            "stderr": redact(proc.stderr, 4000),
            "timeout": False,
        }
    except subprocess.TimeoutExpired as e:
        return {
            "ok": False,
            "returncode": None,
            "stdout": redact((e.stdout or "") if isinstance(e.stdout, str) else "", 2000),
            "stderr": redact((e.stderr or "") if isinstance(e.stderr, str) else "", 2000) + f" timeout after {timeout}s",
            "timeout": True,
        }
    except Exception as e:
        return {"ok": False, "returncode": None, "stdout": "", "stderr": redact(str(e), 2000), "timeout": False}


def which(name: str) -> str | None:
    from shutil import which as _which

    return _which(name)


def read_tail(path: Path, max_bytes: int = 200000) -> str:
    try:
        size = path.stat().st_size
        with path.open("rb") as f:
            if size > max_bytes:
                f.seek(-max_bytes, os.SEEK_END)
            data = f.read()
        return data.decode("utf-8", errors="replace")
    except Exception as e:
        return f"[unreadable: {e}]"


def fmt_bytes(n: float) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    i = 0
    v = float(n)
    while v >= 1024 and i < len(units) - 1:
        v /= 1024
        i += 1
    return f"{v:.1f}{units[i]}"


def load_config() -> dict:
    config = load_json(BASE_DIR / "config" / "guardian.json")
    if not config:
        raise RuntimeError("config/guardian.json not found or invalid")
    return config


def load_thresholds() -> dict:
    thresholds = load_json(BASE_DIR / "config" / "thresholds.json")
    if not thresholds:
        raise RuntimeError("config/thresholds.json not found or invalid")
    return thresholds
