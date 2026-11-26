#!/usr/bin/env python3
"""Көп клиентті жүктеме тесті (14-апта).

Серверді іске қосады (select / poll / epoll), содан кейін қатар:
  * N қалыпты клиент — әрқайсысы M команда жібереді (STATUS/FILES/USERS/PING);
  * 1 «кенет ажырайтын» клиент — қосылып, RST жіберіп жабылады;
  * 1 «үнсіз» клиент — ештеңе жібермей, тайм-аутқа дейін күтеді.
Нәтиже: әр backend үшін өткізу қабілеті (сұрау/с), орташа және p95 кідіріс.

    python3 tests/multiclient_test.py --clients 5 --requests 40
"""

import argparse
import os
import socket
import statistics
import sys
import threading
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "src"))

from sysnet.client import SysNetClient  # noqa: E402
from sysnet.server import SysNetServer  # noqa: E402

CMDS = ["PING", "STATUS", "FILES /etc", "USERS"]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def normal_client(idx, port, n, results, barrier):
    lat, errors = [], 0
    c = SysNetClient("127.0.0.1", port, timeout=10)
    c.connect()
    barrier.wait()                 # барлық клиент бір мезетте бастайды
    for i in range(n):
        cmd = CMDS[i % len(CMDS)]
        t0 = time.perf_counter()
        r = c.request(cmd)
        lat.append((time.perf_counter() - t0) * 1000)
        if r["status"] != "OK":
            errors += 1
    c.request("QUIT")
    c.close()
    results[idx] = {"lat": lat, "errors": errors}


def abrupt_client(port):
    s = socket.create_connection(("127.0.0.1", port))
    s.sendall(b"PING\n")
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
    s.close()                      # RST


def idle_client(port, out):
    s = socket.create_connection(("127.0.0.1", port))
    s.settimeout(10)
    t0 = time.perf_counter()
    data = s.recv(1000)
    out["idle"] = (round(time.perf_counter() - t0, 2), b"TIMEOUT" in data)
    s.close()


def run_backend(backend, clients, requests, timeout):
    port = free_port()
    srv = SysNetServer("127.0.0.1", port, max_clients=clients + 4, timeout=timeout, backend=backend,
                       verbose=False)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    time.sleep(0.4)
    results, extra = {}, {}
    barrier = threading.Barrier(clients + 1)
    threads = [threading.Thread(target=normal_client, args=(i, port, requests, results, barrier))
               for i in range(clients)]
    idle = threading.Thread(target=idle_client, args=(port, extra))
    idle.start()
    for t in threads:
        t.start()
    barrier.wait()
    t0 = time.perf_counter()
    abrupt_client(port)
    for t in threads:
        t.join()
    elapsed = time.perf_counter() - t0
    idle.join()
    time.sleep(0.2)
    srv.stop()
    th.join(3)
    lat = sorted(sum((r["lat"] for r in results.values()), []))
    total = len(lat)
    return {"backend": srv.backend, "clients": clients, "requests": total,
            "errors": sum(r["errors"] for r in results.values()),
            "elapsed": elapsed, "rps": total / elapsed,
            "avg_ms": statistics.mean(lat), "p95_ms": lat[int(0.95 * (total - 1))],
            "peak": srv.stats["peak"], "timeouts": srv.stats["timeouts"],
            "resets": srv.stats["resets"], "idle": extra.get("idle")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--clients", type=int, default=5)
    ap.add_argument("--requests", type=int, default=40)
    ap.add_argument("--timeout", type=int, default=2)
    a = ap.parse_args()
    print(f"Көп клиентті тест: {a.clients} қалыпты клиент × {a.requests} сұрау + "
          f"1 кенет ажырайтын + 1 үнсіз клиент (тайм-аут {a.timeout} с)")
    print(f"{'BACKEND':<16} {'СҰРАУ':>6} {'ҚАТЕ':>5} {'УАҚЫТ,с':>8} {'сұрау/с':>8} "
          f"{'орт.ms':>7} {'p95 ms':>7} {'ПИК':>4} {'TMOUT':>5} {'RST':>4}  ҮНСІЗ КЛИЕНТ")
    ok = True
    for b in ("select", "poll", "auto"):
        r = run_backend(b, a.clients, a.requests, a.timeout)
        print(f"{r['backend']:<16} {r['requests']:>6} {r['errors']:>5} {r['elapsed']:>8.2f} "
              f"{r['rps']:>8.0f} {r['avg_ms']:>7.2f} {r['p95_ms']:>7.2f} {r['peak']:>4} "
              f"{r['timeouts']:>5} {r['resets']:>4}  {r['idle'][0]} с кейін жабылды, TIMEOUT={r['idle'][1]}")
        ok &= r["errors"] == 0 and r["peak"] >= min(a.clients, 3) and r["timeouts"] >= 1
    print("НӘТИЖЕ:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
