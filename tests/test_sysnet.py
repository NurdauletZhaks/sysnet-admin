"""SysNet Admin модульдік және интеграциялық тесттері.

Іске қосу:  python3 -m unittest discover -s tests -v
Тесттер уақытша каталогтар мен кездейсоқ порттарды қолданады,
жүйелік файлдарды өзгертпейді.
"""

import json
import os
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "src"))

from sysnet import config, fsmod, ipc, monitor, netdiag, protocol, security  # noqa: E402
from sysnet.client import SysNetClient  # noqa: E402
from sysnet.server import SysNetServer  # noqa: E402


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_server(**kw):
    port = free_port()
    srv = SysNetServer(host="127.0.0.1", port=port, verbose=False, **kw)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    for _ in range(50):
        if netdiag.check_port("127.0.0.1", port, 0.2):
            break
        time.sleep(0.05)
    return srv, th, port


# ---------------------------------------------------------------- 8-апта
class TestFileSystem(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sysnet_fs_")
        with open(os.path.join(self.tmp, "a.txt"), "w") as fh:
            fh.write("hello")
        os.mkdir(os.path.join(self.tmp, "sub"))
        os.symlink("a.txt", os.path.join(self.tmp, "link"))
        os.mkfifo(os.path.join(self.tmp, "pipe"))
        os.chmod(os.path.join(self.tmp, "a.txt"), 0o640)

    def test_types_and_perms(self):
        entries, errors = fsmod.scan(self.tmp)
        by_name = {os.path.basename(e["path"]): e for e in entries}
        self.assertEqual(by_name["a.txt"]["type"], "қарапайым файл")
        self.assertEqual(by_name["a.txt"]["size"], 5)
        self.assertEqual(by_name["a.txt"]["octal"], "0640")
        self.assertEqual(by_name["a.txt"]["mode"], "-rw-r-----")
        self.assertEqual(by_name["sub"]["type"], "каталог")
        self.assertEqual(by_name["link"]["type"], "символдық сілтеме")
        self.assertEqual(by_name["pipe"]["type"], "FIFO (атаулы арна)")
        self.assertEqual(errors, [])

    def test_missing_path(self):
        with self.assertRaises(FileNotFoundError):
            fsmod.scan("/no/such/dir/xyz")

    def test_report_formats(self):
        entries, errors = fsmod.scan(self.tmp)
        for fmt in ("txt", "csv", "json"):
            out = os.path.join(self.tmp, f"r.{fmt}")
            fsmod.save_report(entries, errors, out, fmt)
            self.assertGreater(os.path.getsize(out), 0)
        with open(os.path.join(self.tmp, "r.json")) as fh:
            self.assertEqual(json.load(fh)["summary"]["count"], len(entries))

    def test_human_size(self):
        self.assertEqual(fsmod.human_size(512), "512B")
        self.assertEqual(fsmod.human_size(1536), "1.5K")


# ---------------------------------------------------------------- конфигурация
class TestConfig(unittest.TestCase):
    def test_broken_config_falls_back(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fh.write("{ бұл JSON емес")
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            cfg = config.load_config(fh.name)
        self.assertIn("WARN", buf.getvalue())
        self.assertEqual(cfg["server"]["port"], 5050)
        os.remove(fh.name)

    def test_partial_override(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"server": {"port": 6000}}, fh)
        cfg = config.load_config(fh.name)
        self.assertEqual(cfg["server"]["port"], 6000)
        self.assertEqual(cfg["server"]["host"], "127.0.0.1")   # әдепкі сақталды
        os.remove(fh.name)


# ---------------------------------------------------------------- 9–10-апта
class TestMonitor(unittest.TestCase):
    def test_readings_in_range(self):
        self.assertTrue(0 <= monitor.cpu_percent(0.1) <= 100)
        m = monitor.mem_info()
        self.assertGreater(m["total_mb"], 0)
        self.assertTrue(0 <= m["percent"] <= 100)
        self.assertTrue(0 <= monitor.disk_info("/")["percent"] <= 100)
        procs, total = monitor.list_processes(3)
        self.assertGreater(total, 0)

    def test_threshold_alert(self):
        alerts = monitor.check_thresholds({"cpu_percent": 95, "mem_percent": 10},
                                          {"cpu_percent": 80, "mem_percent": 85})
        self.assertEqual(len(alerts), 1)
        self.assertIn("cpu_percent", alerts[0])

    def test_threads_with_lock(self):
        tmp = tempfile.mkdtemp()
        csv_path = os.path.join(tmp, "m.csv")
        res = monitor.run_threaded(samples=2, interval=0.1, csv_path=csv_path)
        self.assertEqual(res["threads"], 4)
        self.assertEqual(res["records"], 8)
        with open(csv_path) as fh:
            self.assertEqual(len(fh.readlines()), 9)   # тақырып + 8 жол, жолдар араласпаған

    def test_race_condition(self):
        res = monitor.demo_race(n_threads=4, iterations=20000)
        self.assertEqual(res["Lock-пен"]["lost"], 0)
        self.assertGreater(res["Lock-сыз"]["lost"], 0)


# ---------------------------------------------------------------- 11-апта
class TestIPC(unittest.TestCase):
    def test_whitelist(self):
        self.assertTrue(ipc.execute_safe("whoami", ["whoami"])["ok"])
        self.assertFalse(ipc.execute_safe("rm -rf /", ["whoami"])["ok"])
        self.assertFalse(ipc.execute_safe("whoami; rm x", ["whoami"])["ok"])  # shell жоқ
        self.assertFalse(ipc.execute_safe("", ["whoami"])["ok"])

    def test_pipe_demo(self):
        res = ipc.pipe_demo(["whoami", "date", "reboot"], ["whoami", "date"])
        self.assertEqual(res["child_exit"], 0)
        self.assertNotEqual(res["parent_pid"], res["child_pid"])
        oks = [r["ok"] for r in res["transcript"]]
        self.assertEqual(oks, [True, True, False])
        self.assertEqual(res["transcript"][0]["ppid"], res["parent_pid"])

    def test_fifo_two_processes(self):
        base = os.path.join(tempfile.mkdtemp(), "fifo")
        res = ipc.fifo_demo(base, ["hostname", "id"], ["hostname", "id"])
        self.assertNotEqual(res["server_pid"], res["client_pid"])
        self.assertTrue(all(r["ok"] for r in res["replies"]))
        self.assertFalse(os.path.exists(base + ".req"))   # сервер тазалады

    def test_fifo_no_server(self):
        with self.assertRaises(TimeoutError):
            ipc.fifo_client("/tmp/sysnet_absent_fifo", "date", timeout=0.5)


# ---------------------------------------------------------------- 12–14-апта
class TestProtocol(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(protocol.parse_request("files /etc\n"), ("FILES", "/etc"))
        self.assertEqual(protocol.parse_request("  "), (None, None))

    def test_response(self):
        r = protocol.decode_response(protocol.make_response("PING", "PONG").strip())
        self.assertEqual(r["status"], "OK")
        r = protocol.decode_response(protocol.make_response("X", error="e").strip())
        self.assertEqual(r["status"], "ERR")


class TestServer(unittest.TestCase):
    def test_commands(self):
        srv, th, port = start_server(timeout=5)
        try:
            with SysNetClient("127.0.0.1", port) as c:
                self.assertEqual(c.request("PING")["data"], "PONG")
                st = c.request("STATUS")
                self.assertEqual(st["status"], "OK")
                self.assertIn("mem_percent", st["data"])
                files = c.request("FILES /etc")
                self.assertEqual(files["status"], "OK")
                self.assertGreater(files["data"]["count"], 0)
                self.assertEqual(c.request("USERS")["status"], "OK")
                self.assertEqual(c.request("NET")["status"], "OK")
                self.assertEqual(c.request("BLABLA")["status"], "ERR")
                self.assertEqual(c.request("FILES /no/such")["status"], "ERR")
                self.assertEqual(c.request("QUIT")["data"], "BYE")
        finally:
            srv.stop()
            th.join(3)

    def test_files_outside_root_denied(self):
        root = tempfile.mkdtemp()
        srv, th, port = start_server(allowed_root=root)
        try:
            with SysNetClient("127.0.0.1", port) as c:
                r = c.request("FILES /etc")
                self.assertEqual(r["status"], "ERR")
                self.assertIn("рұқсат", r["error"])
                self.assertEqual(c.request(f"FILES {root}")["status"], "OK")
        finally:
            srv.stop()
            th.join(3)

    def test_auth(self):
        srv, th, port = start_server(token="test-token-123")
        try:
            with SysNetClient("127.0.0.1", port) as c:
                self.assertEqual(c.request("STATUS")["status"], "ERR")      # AUTH-сыз
                self.assertEqual(c.request("AUTH wrong")["status"], "ERR")
                self.assertEqual(c.request("AUTH test-token-123")["status"], "OK")
                self.assertEqual(c.request("STATUS")["status"], "OK")
        finally:
            srv.stop()
            th.join(3)

    def test_timeout_and_disconnect(self):
        srv, th, port = start_server(timeout=1)
        try:
            # 1) кенет ажырау (RST)
            s = socket.create_connection(("127.0.0.1", port))
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
            s.close()
            # 2) әрекетсіз клиент — тайм-аут
            idle = socket.create_connection(("127.0.0.1", port))
            idle.settimeout(4)
            data = idle.recv(1000)
            self.assertIn(b"TIMEOUT", data)
            self.assertEqual(idle.recv(1000), b"")   # сервер жапты
            idle.close()
            time.sleep(0.3)
            self.assertGreaterEqual(srv.stats["timeouts"], 1)
            self.assertEqual(len(srv.clients), 0)
        finally:
            srv.stop()
            th.join(3)

    def test_max_clients(self):
        srv, th, port = start_server(max_clients=2)
        socks = []
        try:
            for _ in range(2):
                c = SysNetClient("127.0.0.1", port).connect()
                c.request("PING")
                socks.append(c)
            extra = socket.create_connection(("127.0.0.1", port))
            extra.settimeout(3)
            self.assertIn("толы".encode(), extra.recv(1000))
            extra.close()
        finally:
            for c in socks:
                c.close()
            srv.stop()
            th.join(3)

    def test_select_and_poll_backends(self):
        for backend in ("select", "poll"):
            srv, th, port = start_server(backend=backend)
            try:
                with SysNetClient("127.0.0.1", port) as c:
                    self.assertEqual(c.request("PING")["data"], "PONG")
                self.assertIn(backend.capitalize(), srv.backend)
            finally:
                srv.stop()
                th.join(3)

    def test_client_server_down(self):
        c = SysNetClient("127.0.0.1", free_port(), timeout=0.5, retries=2)
        with self.assertRaises(ConnectionError):
            c.connect()


# ---------------------------------------------------------------- 13-апта
class TestNetDiag(unittest.TestCase):
    def test_loopback(self):
        ifs = {i["name"]: i for i in netdiag.interfaces()}
        self.assertIn("lo", ifs)
        self.assertEqual(ifs["lo"]["ip"], "127.0.0.1")
        self.assertEqual(ifs["lo"]["mask"], "255.0.0.0")

    def test_listen_port_detected(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            s.listen()
            port = s.getsockname()[1]
            ports = [x["port"] for x in netdiag.tcp_sockets("0A")]
            self.assertIn(port, ports)
            self.assertTrue(netdiag.check_port("127.0.0.1", port))
        self.assertFalse(netdiag.check_port("127.0.0.1", port, 0.3))


# ---------------------------------------------------------------- 15-апта
class TestSecurity(unittest.TestCase):
    def test_perm_conversion(self):
        self.assertEqual(security.rwx_to_octal("rwxr-x---"), "750")
        self.assertEqual(security.rwx_to_octal("-rw-r--r--"), "644")
        self.assertEqual(security.rwx_to_octal("rwsr-xr-x"), "4755")
        self.assertEqual(security.rwx_to_octal("rwxrwxrwt"), "1777")
        self.assertEqual(security.octal_to_rwx("640"), "rw-r-----")
        with self.assertRaises(ValueError):
            security.rwx_to_octal("rwx")

    def test_dangerous_perms_detected(self):
        d = tempfile.mkdtemp(prefix="sysnet_sec_")
        bad = os.path.join(d, "bad777.sh")
        suid = os.path.join(d, "suid_bin")
        wwdir = os.path.join(d, "open_dir")
        safe = os.path.join(d, "safe.txt")
        for p in (bad, suid, safe):
            open(p, "w").close()
        os.mkdir(wwdir)
        os.chmod(bad, 0o777)
        os.chmod(suid, 0o4755)
        os.chmod(wwdir, 0o777)        # sticky bit жоқ
        os.chmod(safe, 0o644)
        found, checked, _ = security.scan_permissions([d])
        self.assertIn(bad, found["mode_777"])
        self.assertIn(bad, found["world_writable"])
        self.assertIn(suid, found["suid"])
        self.assertIn(wwdir, found["ww_dir_no_sticky"])
        self.assertNotIn(safe, sum(found.values(), []))
        os.chmod(wwdir, 0o1777)       # sticky bit қойылды — енді қауіпсіз
        found, _, _ = security.scan_permissions([d])
        self.assertNotIn(wwdir, found["ww_dir_no_sticky"])

    def test_users_audit(self):
        users, findings, shadow = security.audit_users()
        self.assertTrue(any(u["name"] == "root" and u["uid"] == 0 for u in users))
        self.assertIn(shadow, ("OK", "DENIED", "MISSING"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
