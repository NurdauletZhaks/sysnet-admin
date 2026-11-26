"""Процестер арасындағы өзара әрекеттесу — IPC (11-апта).

1) pipe_demo(): os.pipe() + os.fork()
   Parent → (pipe A) → child : команда
   Child  → (pipe B) → parent: жауап
   Анонимді pipe тек туыстас (parent/child) процестер арасында жұмыс істейді.

2) FIFO (атаулы арна): os.mkfifo() файлдық жүйеде арнайы файл жасайды,
   сондықтан ОРТАҚ АТА-АНАСЫ ЖОҚ екі жеке процесс байланыса алады.
   fifo_server() — сұрау FIFO-дан команданы оқып, жауап FIFO-ға жазады.
   fifo_client() — команда жіберіп, жауапты күтеді.

Қауіпсіздік: орындауға тек конфигурациядағы ақ тізімдегі (allowed_commands)
командаларға рұқсат етіледі; shell=True қолданылмайды.
"""

import json
import os
import select
import shlex
import subprocess
import time

from .logger import log_action

DEFAULT_ALLOWED = ["date", "uptime", "whoami", "hostname", "df", "id"]


def execute_safe(command_line, allowed):
    """Ақ тізім бойынша команданы қауіпсіз орындау."""
    try:
        argv = shlex.split(command_line)
    except ValueError as exc:
        return {"ok": False, "error": f"талдау қатесі: {exc}"}
    if not argv:
        return {"ok": False, "error": "бос команда"}
    if argv[0] not in allowed:
        return {"ok": False, "error": f"рұқсат етілмеген команда: {argv[0]}"}
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=5)
        return {"ok": proc.returncode == 0, "code": proc.returncode,
                "output": (proc.stdout or proc.stderr).strip()}
    except FileNotFoundError:
        return {"ok": False, "error": f"команда табылмады: {argv[0]}"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "тайм-аут"}


# ------------------------------------------------------------------ pipe
def _write_msg(fd, obj):
    data = (json.dumps(obj, ensure_ascii=False) + "\n").encode()
    os.write(fd, data)


def _read_msg(fd, timeout=10):
    buf = b""
    while not buf.endswith(b"\n"):
        ready, _, _ = select.select([fd], [], [], timeout)
        if not ready:
            raise TimeoutError("pipe жауабы келмеді")
        chunk = os.read(fd, 4096)
        if not chunk:          # EOF: жазушы жағы жабылды
            break
        buf += chunk
    return json.loads(buf.decode()) if buf.strip() else None


def pipe_demo(commands, allowed=None):
    """Parent/child арасында екі pipe арқылы команда-жауап алмасу."""
    allowed = allowed or DEFAULT_ALLOWED
    p2c_r, p2c_w = os.pipe()   # parent -> child
    c2p_r, c2p_w = os.pipe()   # child  -> parent
    pid = os.fork()
    if pid == 0:  # ------------------- CHILD
        os.close(p2c_w)
        os.close(c2p_r)
        try:
            while True:
                msg = _read_msg(p2c_r, timeout=10)
                if msg is None or msg.get("cmd") == "EXIT":
                    break
                res = execute_safe(msg["cmd"], allowed)
                res.update({"cmd": msg["cmd"], "child_pid": os.getpid(), "ppid": os.getppid()})
                _write_msg(c2p_w, res)
        finally:
            os.close(p2c_r)
            os.close(c2p_w)
            os._exit(0)
    # ----------------------------------- PARENT
    os.close(p2c_r)
    os.close(c2p_w)
    transcript = []
    try:
        for cmd in commands:
            t0 = time.perf_counter()
            _write_msg(p2c_w, {"cmd": cmd})
            reply = _read_msg(c2p_r)
            reply["rtt_ms"] = round((time.perf_counter() - t0) * 1000, 2)
            transcript.append(reply)
            log_action("ipc.pipe", "OK" if reply.get("ok") else "DENIED",
                       f"cmd='{cmd}' child={reply.get('child_pid')}")
        _write_msg(p2c_w, {"cmd": "EXIT"})
    finally:
        os.close(p2c_w)
        os.close(c2p_r)
        _, status = os.waitpid(pid, 0)
    return {"parent_pid": os.getpid(), "child_pid": pid,
            "child_exit": os.waitstatus_to_exitcode(status), "transcript": transcript}


# ------------------------------------------------------------------ FIFO
def _fifo_paths(base):
    return base + ".req", base + ".resp"


def ensure_fifo(path):
    """FIFO жоқ болса жасау; бар файл FIFO емес болса — қате."""
    if os.path.exists(path):
        import stat
        if not stat.S_ISFIFO(os.stat(path).st_mode):
            raise FileExistsError(f"{path} бар, бірақ FIFO емес")
    else:
        os.mkfifo(path, 0o600)   # тек иесі оқи/жаза алады


def fifo_server(base_path, allowed=None, max_requests=None):
    """FIFO сервер: сұрау арнасынан оқиды, жауап арнасына жазады."""
    allowed = allowed or DEFAULT_ALLOWED
    req, resp = _fifo_paths(base_path)
    ensure_fifo(req)
    ensure_fifo(resp)
    print(f"[FIFO-сервер PID {os.getpid()}] күтуде: {req}")
    handled = 0
    try:
        while max_requests is None or handled < max_requests:
            with open(req, "r") as rfh:          # клиент ашқанша бұғатталады
                line = rfh.readline().strip()
            if not line:
                continue
            msg = json.loads(line)
            if msg.get("cmd") == "EXIT":
                break
            res = execute_safe(msg["cmd"], allowed)
            res.update({"cmd": msg["cmd"], "server_pid": os.getpid()})
            with open(resp, "w") as wfh:
                wfh.write(json.dumps(res, ensure_ascii=False) + "\n")
            handled += 1
            log_action("ipc.fifo.server", "OK" if res["ok"] else "DENIED", f"cmd='{msg['cmd']}'")
            print(f"[FIFO-сервер] '{msg['cmd']}' -> ok={res['ok']}")
    finally:
        for p in (req, resp):
            try:
                os.unlink(p)
            except FileNotFoundError:
                pass
    return handled


def fifo_client(base_path, command, timeout=5):
    """FIFO клиент: команда жіберу және жауап алу."""
    req, resp = _fifo_paths(base_path)
    deadline = time.time() + timeout
    while not os.path.exists(req):
        if time.time() > deadline:
            raise TimeoutError("FIFO сервері іске қосылмаған")
        time.sleep(0.1)
    # O_NONBLOCK|O_WRONLY оқушы болмаса ENXIO береді — серверді тексеру тәсілі
    while True:
        try:
            fd = os.open(req, os.O_WRONLY | os.O_NONBLOCK)
            break
        except OSError:
            if time.time() > deadline:
                raise TimeoutError("FIFO оқушысы жоқ")
            time.sleep(0.1)
    os.set_blocking(fd, True)
    with os.fdopen(fd, "w") as wfh:
        wfh.write(json.dumps({"cmd": command, "client_pid": os.getpid()}) + "\n")
    if command == "EXIT":
        return {"ok": True, "output": "сервер тоқтатылды"}
    with open(resp, "r") as rfh:
        reply = json.loads(rfh.readline())
    log_action("ipc.fifo.client", "OK" if reply.get("ok") else "DENIED", f"cmd='{command}'")
    return reply


def fifo_demo(base_path, commands, allowed=None):
    """Екі ЖЕКЕ процесс: сервер `subprocess` арқылы жаңа интерпретаторда іске қосылады."""
    src_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    server = subprocess.Popen(
        ["python3", os.path.join(src_dir, "sysnet_admin.py"), "ipc", "fifo-server",
         "--path", base_path, "--max", str(len(commands))],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    replies = []
    try:
        for cmd in commands:
            replies.append(fifo_client(base_path, cmd))
    finally:
        try:
            out, _ = server.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
            out, _ = server.communicate()
    return {"server_pid": server.pid, "client_pid": os.getpid(),
            "server_log": out.strip().splitlines(), "replies": replies}
