"""Журналдау модулі.

Әр әрекет logs/admin.log файлына мына өрістермен жазылады:
    күн уақыт | деңгей | user=<пайдаланушы> | action=<әрекет> | result=<нәтиже> | <толығырақ>

logging модулі ішкі Lock қолданады, сондықтан бірнеше ағыннан жазу
қауіпсіз (жолдар араласпайды).
"""

import getpass
import logging
import os

from .config import load_config, project_path

_LOGGER_NAME = "sysnet"
_configured = False


def current_user():
    """Ағымдағы пайдаланушы атын алу (контейнерде getpass құлауы мүмкін)."""
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 — кез келген жағдайда UID қайтарамыз
        return f"uid{os.getuid()}"


def get_logger():
    """Бір рет бапталатын ортақ logger."""
    global _configured
    logger = logging.getLogger(_LOGGER_NAME)
    if not _configured:
        cfg = load_config()
        log_path = project_path(cfg["log_file"])
        try:
            os.makedirs(os.path.dirname(log_path), exist_ok=True)
            handler = logging.FileHandler(log_path, encoding="utf-8")
        except PermissionError:
            # logs/ каталогына жазу рұқсаты жоқ (мысалы, басқа пайдаланушы) —
            # пайдаланушының үй каталогындағы резервтік журналға жазамыз
            fallback = os.path.join(os.path.expanduser("~"), ".sysnet", "admin.log")
            os.makedirs(os.path.dirname(fallback), exist_ok=True)
            handler = logging.FileHandler(fallback, encoding="utf-8")
            print(f"[WARN] {log_path} файлына жазу рұқсаты жоқ; журнал: {fallback}")
        handler.setFormatter(
            logging.Formatter("%(asctime)s | %(levelname)-7s | %(message)s",
                              datefmt="%Y-%m-%d %H:%M:%S")
        )
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
        _configured = True
    return logger


def log_action(action, result, details="", level=logging.INFO, user=None):
    """Әрекетті стандартты форматта тіркеу.

    action  — әрекет атауы (мысалы, fs.scan, net.server.cmd)
    result  — OK / FAIL / WARN / DENIED / TIMEOUT ...
    details — қосымша мәлімет
    """
    user = user or current_user()
    msg = f"user={user} | action={action} | result={result}"
    if details:
        msg += f" | {details}"
    get_logger().log(level, msg)
