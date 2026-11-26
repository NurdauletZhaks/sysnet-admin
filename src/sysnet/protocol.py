"""SysNet қолданба протоколы (12-апта). OSI бойынша — 7-деңгей (қолданбалы).

Тасымалдау: TCP (4-деңгей), мәтіндік, жолға негізделген (әр хабар '\n'-мен аяқталады).

Сұрау (клиент → сервер), UTF-8:
    COMMAND [аргумент]\n

Командалар:
    HELP              — командалар тізімі
    PING              — байланысты тексеру (жауап: PONG)
    AUTH <token>      — токен арқылы аутентификация (сервер SYSNET_TOKEN орнатса міндетті)
    STATUS            — CPU, жад, диск, жүктеме, процестер саны
    FILES [жол]       — каталогтағы файлдар (иесі, құқық, өлшем), ең көбі 50 жазба
    USERS             — жүйе пайдаланушылары (UID ≥ 1000 және root), кіре алатындары
    NET               — желілік интерфейстер мен тыңдалып тұрған порттар
    QUIT              — қосылымды жабу

Жауап (сервер → клиент): бір жолдық JSON
    {"status": "OK"|"ERR", "cmd": "<команда>", "data": <нәтиже> | "error": "<себебі>",
     "time": "YYYY-MM-DD HH:MM:SS"}\n
"""

import json
import time

ENCODING = "utf-8"
MAX_LINE = 4096
COMMANDS = ["HELP", "PING", "AUTH", "STATUS", "FILES", "USERS", "NET", "QUIT"]


def parse_request(line):
    """Сұрау жолын (COMMAND, arg) кортежіне бөлу."""
    line = line.strip()
    if not line:
        return None, None
    parts = line.split(maxsplit=1)
    return parts[0].upper(), (parts[1] if len(parts) > 1 else None)


def make_response(cmd, data=None, error=None):
    body = {"status": "ERR" if error else "OK", "cmd": cmd,
            "time": time.strftime("%Y-%m-%d %H:%M:%S")}
    if error:
        body["error"] = error
    else:
        body["data"] = data
    return (json.dumps(body, ensure_ascii=False) + "\n").encode(ENCODING)


def decode_response(raw):
    return json.loads(raw.decode(ENCODING))
