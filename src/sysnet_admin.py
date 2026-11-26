#!/usr/bin/env python3
"""SysNet Admin — командалық жол құралының кіру нүктесі.

Мысалдар:
    python3 src/sysnet_admin.py fs scan /etc --depth 1 --out reports/fs_etc.txt
    python3 src/sysnet_admin.py io bench --size 4 --block 64
    python3 src/sysnet_admin.py monitor snapshot
    python3 src/sysnet_admin.py monitor threads --samples 5
    python3 src/sysnet_admin.py monitor race
    python3 src/sysnet_admin.py ipc pipe "date" "whoami" "rm -rf /"
    python3 src/sysnet_admin.py ipc fifo-demo "hostname" "uptime"
    python3 src/sysnet_admin.py net server --port 5050
    python3 src/sysnet_admin.py net client STATUS "FILES /etc" USERS
    python3 src/sysnet_admin.py net diag --check 127.0.0.1:5050
    python3 src/sysnet_admin.py security audit --paths /etc /tmp
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from sysnet import __version__  # noqa: E402
from sysnet.config import load_config, project_path  # noqa: E402
from sysnet.logger import log_action  # noqa: E402


def port_type(value):
    """Порт нөмірін тексеру: 1–65535 аралығындағы бүтін сан."""
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"порт сан болуы керек: {value!r}")
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"порт 1–65535 аралығында болуы керек: {port}")
    return port


def build_parser():
    p = argparse.ArgumentParser(prog="sysnet_admin",
                                description="SysNet Admin — Linux серверін жүйелік және "
                                            "желілік әкімшілендіру құралы")
    p.add_argument("--version", action="version", version=f"SysNet Admin {__version__}")
    p.add_argument("--config", help="конфигурация файлының жолы")
    sub = p.add_subparsers(dest="module", required=True, metavar="МОДУЛЬ")

    # fs
    fs = sub.add_parser("fs", help="файлдық жүйе модулі (8-апта)")
    fs_sub = fs.add_subparsers(dest="action", required=True)
    sc = fs_sub.add_parser("scan", help="каталогты рекурсивті қарау")
    sc.add_argument("path")
    sc.add_argument("--depth", type=int, default=None, help="ең үлкен тереңдік")
    sc.add_argument("--out", help="есеп файлы")
    sc.add_argument("--format", choices=["txt", "csv", "json"], default="txt")
    sc.add_argument("--show", type=int, default=20, help="экранға шығатын жол саны")

    # io
    io = sub.add_parser("io", help="енгізу/шығару тәжірибесі (9-апта)")
    io_sub = io.add_subparsers(dest="action", required=True)
    b = io_sub.add_parser("bench", help="буферленген/буферленбеген жазуды салыстыру")
    b.add_argument("--size", type=float, default=4, help="көлемі, MB")
    b.add_argument("--block", type=int, default=64, help="блок өлшемі, байт")
    b.add_argument("--out", default="reports/io_bench.json")

    # monitor
    mon = sub.add_parser("monitor", help="ресурстар мониторингі (9–10-апта)")
    mon.add_argument("action", choices=["snapshot", "threads", "race"])
    mon.add_argument("--out")
    mon.add_argument("--samples", type=int)

    # ipc
    ipc = sub.add_parser("ipc", help="pipe / FIFO (11-апта)")
    ipc_sub = ipc.add_subparsers(dest="action", required=True)
    pp = ipc_sub.add_parser("pipe", help="parent/child pipe арқылы команда алмасу")
    pp.add_argument("commands", nargs="*", default=["date", "whoami", "uptime"])
    fd = ipc_sub.add_parser("fifo-demo", help="екі жеке процесс FIFO арқылы")
    fd.add_argument("commands", nargs="*", default=["hostname", "id", "date"])
    fs_ = ipc_sub.add_parser("fifo-server", help="FIFO серверін іске қосу")
    fs_.add_argument("--path")
    fs_.add_argument("--max", type=int, default=None)
    fc = ipc_sub.add_parser("fifo-client", help="FIFO серверіне команда жіберу")
    fc.add_argument("command")
    fc.add_argument("--path")

    # net
    net = sub.add_parser("net", help="TCP сервер/клиент, диагностика (12–14-апта)")
    net_sub = net.add_subparsers(dest="action", required=True)
    srv = net_sub.add_parser("server", help="көп клиентті TCP сервер")
    srv.add_argument("--host")
    srv.add_argument("--port", type=port_type)
    srv.add_argument("--backend", choices=["auto", "select", "poll"], default="auto")
    srv.add_argument("--timeout", type=int, help="клиент тайм-ауты, с")
    srv.add_argument("--max-clients", type=int)
    srv.add_argument("--duration", type=float, help="N секундтан соң тоқтау (тест үшін)")
    srv.add_argument("--root", default="/", help="FILES командасына рұқсат етілген түбір")
    cl = net_sub.add_parser("client", help="TCP клиент")
    cl.add_argument("commands", nargs="*", help="командалар; бос болса — интерактивті режим")
    cl.add_argument("--host")
    cl.add_argument("--port", type=port_type)
    cl.add_argument("--raw", action="store_true", help="JSON жауапты өзгертпей шығару")
    dg = net_sub.add_parser("diag", help="IP, маска, шлюз, порттар, OSI кестесі")
    dg.add_argument("--check", nargs="*", default=[], help="host:port тексеру")

    # security
    sec = sub.add_parser("security", help="қауіпсіздік аудиті (15-апта)")
    sec_sub = sec.add_subparsers(dest="action", required=True)
    au = sec_sub.add_parser("audit", help="пайдаланушы/топ/құқық тексеруі")
    au.add_argument("--paths", nargs="*")
    au.add_argument("--out", default="reports/security_audit.json")
    cv = sec_sub.add_parser("perm", help="rwx <-> сандық құқық түрлендіру")
    cv.add_argument("value", help="мысалы: rwxr-x--- немесе 750")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.config:
        os.environ["SYSNET_CONFIG"] = args.config
    cfg = load_config()

    if args.module == "fs":
        from sysnet import fsmod
        out = project_path(args.out) if args.out else None
        return fsmod.run(args.path, out=out, fmt=args.format, max_depth=args.depth, show=args.show)

    if args.module == "io":
        from sysnet import iobench
        return iobench.run(out=project_path(args.out), size_mb=args.size, block=args.block)

    if args.module == "monitor":
        from sysnet import monitor
        out = project_path(args.out) if args.out else (
            project_path("reports/monitor.csv") if args.action == "threads" else None)
        return monitor.run(args.action, cfg, out=out, samples=args.samples)

    if args.module == "ipc":
        from sysnet import ipc
        allowed = cfg["ipc"]["allowed_commands"]
        base = getattr(args, "path", None) or cfg["ipc"]["fifo_path"]
        if args.action == "pipe":
            res = ipc.pipe_demo(args.commands, allowed)
            print(f"Parent PID={res['parent_pid']}  Child PID={res['child_pid']}  (pipe ×2)")
            for r in res["transcript"]:
                status = "OK" if r.get("ok") else "БАС ТАРТЫЛДЫ"
                body = r.get("output") or r.get("error")
                print(f"  parent → child: '{r['cmd']}'\n  child  → parent [{status}, {r['rtt_ms']} ms]: {body}")
            print(f"Child аяқталды, exit code={res['child_exit']}")
            return 0
        if args.action == "fifo-demo":
            res = ipc.fifo_demo(base, args.commands, allowed)
            print(f"FIFO: {base}.req / {base}.resp")
            print(f"Сервер процесі PID={res['server_pid']}, клиент процесі PID={res['client_pid']}")
            for cmd, r in zip(args.commands, res["replies"]):
                print(f"  client → server: '{cmd}'  ←  [{'OK' if r.get('ok') else 'БАС ТАРТЫЛДЫ'}] "
                      f"{r.get('output') or r.get('error')}")
            print("Сервер журналы:")
            for line in res["server_log"]:
                print("  " + line)
            return 0
        if args.action == "fifo-server":
            ipc.fifo_server(base, allowed, args.max)
            return 0
        if args.action == "fifo-client":
            r = ipc.fifo_client(base, args.command)
            print(r.get("output") or r.get("error"))
            return 0 if r.get("ok") else 1

    if args.module == "net":
        scfg = cfg["server"]
        if args.action == "server":
            from sysnet.server import SysNetServer
            token = os.environ.get(scfg.get("token_env", "SYSNET_TOKEN"))
            srv = SysNetServer(host=args.host or scfg["host"], port=args.port or scfg["port"],
                               max_clients=args.max_clients or scfg["max_clients"],
                               timeout=args.timeout or scfg["client_timeout_sec"],
                               token=token, backend=args.backend, allowed_root=args.root)
            try:
                srv.serve_forever(duration=args.duration)
            except OSError as exc:
                print(f"[ҚАТЕ] Серверді іске қосу мүмкін емес: {exc}")
                return 2
            return 0
        if args.action == "client":
            from sysnet.client import SysNetClient, pretty
            import json
            ccfg = cfg["client"]
            c = SysNetClient(args.host or scfg["host"], args.port or scfg["port"],
                             timeout=ccfg["connect_timeout_sec"], retries=ccfg["retries"])
            try:
                c.connect()
            except ConnectionError as exc:
                print(f"[ҚАТЕ] {exc}")
                return 3
            show = (lambda r: json.dumps(r, ensure_ascii=False)) if args.raw else pretty
            try:
                if args.commands:
                    for cmd in args.commands:
                        print(f"> {cmd}")
                        print(show(c.request(cmd)))
                else:
                    print("SysNet клиенті. HELP — командалар, QUIT — шығу.")
                    while True:
                        try:
                            line = input("sysnet> ").strip()
                        except EOFError:
                            line = "QUIT"
                        if not line:
                            continue
                        print(show(c.request(line)))
                        if line.upper() == "QUIT":
                            break
            except (ConnectionError, OSError) as exc:
                print(f"[ҚАТЕ] Байланыс үзілді: {exc}")
                return 3
            finally:
                c.close()
            return 0
        if args.action == "diag":
            from sysnet import netdiag
            netdiag.print_report(args.check)
            return 0

    if args.module == "security":
        from sysnet import security
        if args.action == "audit":
            paths = args.paths or cfg["security"]["scan_paths"]
            return security.run(paths, cfg["security"]["max_files"], project_path(args.out))
        if args.action == "perm":
            v = args.value
            try:
                if v.isdigit():
                    print(f"{v} -> {security.octal_to_rwx(v)}")
                else:
                    print(f"{v} -> {security.rwx_to_octal(v)}")
            except ValueError as exc:
                print(f"[ҚАТЕ] {exc}")
                return 2
            return 0
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nТоқтатылды (Ctrl+C)")
        sys.exit(130)
    except Exception as exc:  # күтпеген қатені журналға жазып, түсінікті хабар беру
        log_action("main", "FAIL", f"{type(exc).__name__}: {exc}")
        print(f"[ҚАТЕ] {type(exc).__name__}: {exc}")
        sys.exit(1)
