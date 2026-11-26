"""TCP клиент (12-апта).

Қосылу тайм-ауты және қайта қосылу әрекеттері (retries) бар:
сервер қолжетімсіз болса немесе байланыс үзілсе, клиент құламайды,
түсінікті хабар шығарып, журналға жазады.
"""

import json
import socket
import time

from .logger import log_action
from .protocol import ENCODING


class SysNetClient:
    def __init__(self, host="127.0.0.1", port=5050, timeout=5, retries=3):
        self.host, self.port = host, port
        self.timeout, self.retries = timeout, retries
        self.sock = None
        self.buf = b""

    def connect(self):
        last_exc = None
        for attempt in range(1, self.retries + 1):
            try:
                self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
                log_action("net.client.connect", "OK", f"{self.host}:{self.port} attempt={attempt}")
                return self
            except (ConnectionRefusedError, socket.timeout, OSError) as exc:
                last_exc = exc
                log_action("net.client.connect", "FAIL",
                           f"{self.host}:{self.port} attempt={attempt} {exc}")
                time.sleep(min(0.5 * attempt, 2))
        raise ConnectionError(f"{self.host}:{self.port} серверіне қосылу мүмкін болмады "
                              f"({self.retries} әрекет): {last_exc}")

    def _readline(self):
        while b"\n" not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("сервер байланысты жапты")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return json.loads(line.decode(ENCODING))

    def request(self, line):
        if not self.sock:
            raise ConnectionError("қосылым жоқ")
        try:
            self.sock.sendall((line.strip() + "\n").encode(ENCODING))
            resp = self._readline()
        except socket.timeout:
            log_action("net.client.request", "TIMEOUT", f"cmd={line}")
            raise
        except (BrokenPipeError, ConnectionResetError) as exc:
            log_action("net.client.request", "FAIL", f"cmd={line} байланыс үзілді: {exc}")
            raise ConnectionError(f"байланыс үзілді: {exc}") from exc
        log_action("net.client.request", resp.get("status"), f"cmd={line}")
        return resp

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            finally:
                self.sock = None

    def __enter__(self):
        return self.connect()

    def __exit__(self, *exc):
        self.close()


def pretty(resp):
    """Жауапты адам оқитын түрде басып шығару."""
    if resp.get("status") != "OK":
        return f"[{resp.get('status')}] {resp.get('cmd')}: {resp.get('error')}"
    data = resp.get("data")
    cmd = resp.get("cmd")
    if cmd == "STATUS":
        s = data["server"]
        return (f"[OK] {resp['time']} хост={data['hostname']}\n"
                f"  CPU {data['cpu_percent']}% | RAM {data['mem_used_mb']}/{data['mem_total_mb']} MB "
                f"({data['mem_percent']}%) | Диск {data['disk_percent']}% | load {data['load']}\n"
                f"  Процестер: {data['processes']} | сервер: {s['backend']}, "
                f"клиенттер={s['clients']}, барлығы қабылданды={s['accepted']}, пик={s['peak']}")
    if cmd == "FILES":
        lines = [f"[OK] {data['path']} ({data['count']} жазба)"]
        for it in data["items"]:
            if "error" in it:
                lines.append(f"  {'?':<10} {it['name']} — {it['error']}")
            else:
                lines.append(f"  {it['mode']:<10} {it['octal']:<5} {it['owner']:<8} {it['group']:<8} "
                             f"{it['size']:>8} {it['mtime']} {it['name']}")
        return "\n".join(lines)
    if cmd == "USERS":
        lines = [f"[OK] барлығы {data['total']} пайдаланушы; кіре алатындары: {', '.join(data['login'])}"]
        for u in data["users"]:
            lines.append(f"  {u['name']:<12} uid={u['uid']:<6} home={u['home']:<16} shell={u['shell']}")
        return "\n".join(lines)
    return f"[OK] {cmd}: {json.dumps(data, ensure_ascii=False)}"
