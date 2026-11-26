"""Конфигурацияны жүктеу модулі.

Конфигурация JSON файлынан оқылады. Файл жоқ немесе бүлінген болса,
әдепкі мәндер қолданылады — бағдарлама құламайды.
Құпиясөздер мен токендер конфигурацияда да, кодта да сақталмайды:
олар тек ортаның айнымалысынан (environment variable) алынады.
"""

import copy
import json
import os

# Жоба түбірі: src/sysnet/config.py -> ../../
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DEFAULT_CONFIG_PATH = os.path.join(PROJECT_ROOT, "config", "config.json")

DEFAULTS = {
    "log_file": "logs/admin.log",
    "reports_dir": "reports",
    "monitor": {
        "interval_sec": 1.0,
        "samples": 5,
        "thresholds": {"cpu_percent": 80.0, "mem_percent": 85.0, "disk_percent": 90.0},
        "disk_path": "/",
    },
    "server": {
        "host": "127.0.0.1",
        "port": 5050,
        "max_clients": 16,
        "client_timeout_sec": 30,
        "token_env": "SYSNET_TOKEN",
    },
    "client": {"connect_timeout_sec": 5, "retries": 3},
    "ipc": {
        "fifo_path": "/tmp/sysnet_fifo",
        "allowed_commands": ["date", "uptime", "whoami", "hostname", "df", "id"],
    },
    "security": {"scan_paths": ["/etc", "/tmp", "/home"], "max_files": 20000},
}


def _merge(base, override):
    """Сөздіктерді рекурсивті біріктіру (override мәндері басым)."""
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = value
    return result


def load_config(path=None):
    """Конфигурацияны оқу. Қате болса — әдепкі мәндерді қайтару."""
    path = path or os.environ.get("SYSNET_CONFIG", DEFAULT_CONFIG_PATH)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            user_cfg = json.load(fh)
    except FileNotFoundError:
        user_cfg = {}
    except (json.JSONDecodeError, PermissionError) as exc:
        print(f"[WARN] Конфигурация оқылмады ({exc}); әдепкі мәндер қолданылады")
        user_cfg = {}
    return _merge(DEFAULTS, user_cfg)


def project_path(relative):
    """Салыстырмалы жолды жоба түбіріне қатысты абсолютті жолға айналдыру."""
    if os.path.isabs(relative):
        return relative
    return os.path.join(PROJECT_ROOT, relative)
