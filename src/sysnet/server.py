"""Көп клиентті TCP сервер (12 және 14-апта).

Мультиплекстеу: `selectors.DefaultSelector` — Linux-та epoll, болмаса poll/select.
`--backend select|poll` арқылы нақты механизмді таңдауға болады.
Бір ағын, бұғатталмайтын (non-blocking) сокеттер: бір клиент баяу болса да
басқалары күтпейді.

Өңделетін ерекше жағдайлар:
  * клиент ажырады: recv() == b'' (FIN) немесе ConnectionResetError (RST);
  * тайм-аут: client_timeout_sec ішінде әрекет болмаса — сервер жабады;
  * тым ұзын жол (> MAX_LINE) — қате жауап және жабу;
  * max_clients шегі — жаңа клиентке «сервер толы» жауабы;
  * аутентификация: SYSNET_TOKEN орнатылса, AUTH-сыз командалар DENIED;
  * SIGINT/SIGTERM — барлық қосылымдарды дұрыс жабу.
"""

import os
import selectors
import signal
import socket
import threading
import time

from . import monitor, netdiag, security
from .logger import log_action
from .protocol import COMMANDS, MAX_LINE, make_response, parse_request


class ClientState:
    def __init__(self, sock, addr):
        self.sock = sock
        self.addr = f"{addr[0]}:{addr[1]}"
        self.inbuf = b""
        self.outbuf = b""
        self.last_active = time.monotonic()
        self.connected_at = time.monotonic()
        self.authed = False
        self.commands = 0
        self.closing = False


class SysNetServer:
    def __init__(self, host="127.0.0.1", port=5050, max_clients=16, timeout=30,
                 token=None, backend="auto", allowed_root="/", verbose=True):
        self.host, self.port = host, port
        self.max_clients = max_clients
        self.timeout = timeout
        self.token = token
        self.allowed_root = os.path.abspath(allowed_root)
        self.verbose = verbose
        if backend == "select":
            self.sel = selectors.SelectSelector()
        elif backend == "poll":
            self.sel = selectors.PollSelector()
        else:
            self.sel = selectors.DefaultSelector()
        self.backend = type(self.sel).__name__
        self.clients = {}
        self.running = False
        self.stats = {"accepted": 0, "rejected": 0, "commands": 0, "timeouts": 0,
                      "resets": 0, "peak": 0}
        # CPU мәнін фондық ағын жаңартады, сонда STATUS цикліді бұғаттамайды
        self._cpu = 0.0
        self._cpu_lock = threading.Lock()

    # ------------------------------------------------------------ фондық CPU
    def _cpu_sampler(self):
        while self.running:
            try:
                val = monitor.cpu_percent(1.0)
                with self._cpu_lock:
                    self._cpu = val
            except OSError:
                time.sleep(1)

    # ------------------------------------------------------------ командалар
    def handle_command(self, client, line):
        cmd, arg = parse_request(line)
        if cmd is None:
            return None
        self.stats["commands"] += 1
        client.commands += 1
        if cmd not in COMMANDS:
            log_action("net.server.cmd", "FAIL", f"client={client.addr} cmd={cmd} белгісіз")
            return make_response(cmd, error=f"белгісіз команда; HELP қараңыз")
        if self.token and not client.authed and cmd not in ("AUTH", "HELP", "PING", "QUIT"):
            log_action("net.server.cmd", "DENIED", f"client={client.addr} cmd={cmd} auth жоқ")
            return make_response(cmd, error="қол жеткізуге тыйым салынған: алдымен AUTH <token>")
        try:
            data = self._dispatch(client, cmd, arg)
        except PermissionError as exc:
            log_action("net.server.cmd", "DENIED", f"client={client.addr} cmd={cmd} {exc}")
            return make_response(cmd, error=f"рұқсат жоқ: {exc}")
        except (FileNotFoundError, NotADirectoryError, ValueError) as exc:
            log_action("net.server.cmd", "FAIL", f"client={client.addr} cmd={cmd} {exc}")
            return make_response(cmd, error=str(exc))
        log_action("net.server.cmd", "OK", f"client={client.addr} cmd={cmd} arg={arg}")
        return make_response(cmd, data)

    def _dispatch(self, client, cmd, arg):
        if cmd == "HELP":
            return {"commands": COMMANDS, "auth_required": bool(self.token)}
        if cmd == "PING":
            return "PONG"
        if cmd == "QUIT":
            client.closing = True
            return "BYE"
        if cmd == "AUTH":
            if not self.token:
                return "аутентификация қажет емес"
            if arg and arg.strip() == self.token:
                client.authed = True
                return "AUTH OK"
            raise PermissionError("токен қате")
        if cmd == "STATUS":
            with self._cpu_lock:
                cpu = self._cpu
            mem = monitor.mem_info()
            disk = monitor.disk_info("/")
            _, nproc = monitor.list_processes(0)
            return {"hostname": socket.gethostname(), "cpu_percent": cpu,
                    "mem_percent": mem["percent"], "mem_used_mb": mem["used_mb"],
                    "mem_total_mb": mem["total_mb"], "disk_percent": disk["percent"],
                    "load": monitor.load_avg(), "processes": nproc,
                    "server": {"backend": self.backend, "clients": len(self.clients),
                               **self.stats}}
        if cmd == "FILES":
            path = os.path.abspath(arg or ".")
            if not path.startswith(self.allowed_root):
                raise PermissionError(f"{path} рұқсат етілген түбірден ({self.allowed_root}) тыс")
            if not os.path.isdir(path):
                raise NotADirectoryError(f"каталог емес немесе жоқ: {path}")
            from .fsmod import describe
            names = sorted(os.listdir(path))[:50]
            items = []
            for n in names:
                try:
                    d = describe(os.path.join(path, n))
                    items.append({k: d[k] for k in ("mode", "octal", "owner", "group", "size", "mtime")}
                                 | {"name": n})
                except (PermissionError, FileNotFoundError):
                    items.append({"name": n, "error": "рұқсат жоқ"})
            return {"path": path, "count": len(items), "items": items}
        if cmd == "USERS":
            users, _, _ = security.audit_users()
            shown = [u for u in users if u["uid"] == 0 or u["login"]]
            return {"total": len(users), "login": [u["name"] for u in users if u["login"]],
                    "users": shown}
        if cmd == "NET":
            return {"interfaces": [{k: i.get(k) for k in ("name", "ip", "mask", "mac")}
                                   for i in netdiag.interfaces()],
                    "gateway": netdiag.default_gateway(),
                    "listening": [s["local"] for s in netdiag.tcp_sockets("0A")]}
        raise ValueError("өңделмеген команда")

    # ------------------------------------------------------------ желі
    def _accept(self, lsock):
        try:
            conn, addr = lsock.accept()
        except BlockingIOError:
            return
        conn.setblocking(False)
        if len(self.clients) >= self.max_clients:
            self.stats["rejected"] += 1
            try:
                conn.send(make_response("CONNECT", error="сервер толы, кейінірек қосылыңыз"))
            except OSError:
                pass
            conn.close()
            log_action("net.server.accept", "FAIL", f"client={addr[0]}:{addr[1]} шектен асты")
            return
        client = ClientState(conn, addr)
        self.clients[conn] = client
        self.stats["accepted"] += 1
        self.stats["peak"] = max(self.stats["peak"], len(self.clients))
        self.sel.register(conn, selectors.EVENT_READ, client)
        log_action("net.server.accept", "OK", f"client={client.addr} active={len(self.clients)}")

    def _close(self, client, reason):
        try:
            self.sel.unregister(client.sock)
        except (KeyError, ValueError):
            pass
        try:
            client.sock.close()
        except OSError:
            pass
        self.clients.pop(client.sock, None)
        dur = time.monotonic() - client.connected_at
        log_action("net.server.close", "TIMEOUT" if reason == "timeout" else "OK",
                   f"client={client.addr} reason={reason} cmds={client.commands} dur={dur:.1f}s")

    def _read(self, client):
        try:
            data = client.sock.recv(4096)
        except BlockingIOError:
            return
        except (ConnectionResetError, ConnectionAbortedError):
            self.stats["resets"] += 1
            self._close(client, "connection reset (RST)")
            return
        if not data:                       # FIN: клиент ажырады
            self._close(client, "client disconnected (FIN)")
            return
        client.last_active = time.monotonic()
        client.inbuf += data
        if len(client.inbuf) > MAX_LINE and b"\n" not in client.inbuf:
            client.outbuf += make_response("?", error="жол тым ұзын")
            client.inbuf = b""
            client.closing = True
        while b"\n" in client.inbuf:
            raw, client.inbuf = client.inbuf.split(b"\n", 1)
            try:
                line = raw.decode("utf-8")
            except UnicodeDecodeError:
                client.outbuf += make_response("?", error="UTF-8 емес деректер")
                continue
            resp = self.handle_command(client, line)
            if resp:
                client.outbuf += resp
        if client.outbuf:
            self.sel.modify(client.sock, selectors.EVENT_READ | selectors.EVENT_WRITE, client)

    def _write(self, client):
        try:
            sent = client.sock.send(client.outbuf)
            client.outbuf = client.outbuf[sent:]
        except BlockingIOError:
            return
        except (BrokenPipeError, ConnectionResetError):
            self.stats["resets"] += 1
            self._close(client, "broken pipe")
            return
        if not client.outbuf:
            if client.closing:
                self._close(client, "QUIT")
            else:
                self.sel.modify(client.sock, selectors.EVENT_READ, client)

    def _check_timeouts(self):
        now = time.monotonic()
        for client in list(self.clients.values()):
            if now - client.last_active > self.timeout:
                self.stats["timeouts"] += 1
                try:
                    client.sock.send(make_response("TIMEOUT", error=f"{self.timeout} с әрекетсіздік"))
                except OSError:
                    pass
                self._close(client, "timeout")

    def stop(self, *_):
        self.running = False

    def serve_forever(self, duration=None):
        lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            lsock.bind((self.host, self.port))
        except OSError as exc:
            log_action("net.server.start", "FAIL", f"{self.host}:{self.port} {exc}")
            raise
        lsock.listen(64)
        lsock.setblocking(False)
        self.sel.register(lsock, selectors.EVENT_READ, None)
        self.running = True
        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGINT, self.stop)
            signal.signal(signal.SIGTERM, self.stop)
        threading.Thread(target=self._cpu_sampler, daemon=True).start()
        if self.verbose:
            print(f"[SERVER] {self.host}:{self.port} тыңдалуда; backend={self.backend}; "
              f"max_clients={self.max_clients}; timeout={self.timeout}s; "
                  f"auth={'иә' if self.token else 'жоқ'}", flush=True)
        log_action("net.server.start", "OK", f"{self.host}:{self.port} backend={self.backend}")
        started = time.monotonic()
        try:
            while self.running:
                for key, mask in self.sel.select(timeout=0.5):
                    if key.data is None:
                        self._accept(key.fileobj)
                        continue
                    client = key.data
                    if mask & selectors.EVENT_READ and client.sock in self.clients:
                        self._read(client)
                    if mask & selectors.EVENT_WRITE and client.sock in self.clients:
                        self._write(client)
                self._check_timeouts()
                if duration and time.monotonic() - started > duration:
                    break
        finally:
            for client in list(self.clients.values()):
                self._close(client, "server shutdown")
            self.sel.unregister(lsock)
            lsock.close()
            self.sel.close()
            if self.verbose:
                print(f"[SERVER] тоқтатылды. Статистика: {self.stats}", flush=True)
            log_action("net.server.stop", "OK", f"stats={self.stats}")
