"""Ресурстар мониторингі және ағындар (9–10-апта).

Деректер /proc виртуалды файлдық жүйесінен оқылады (сыртқы кітапханасыз):
    /proc/stat      — CPU уақыттары
    /proc/meminfo   — жедел жад
    /proc/loadavg   — жүктеме
    /proc/[pid]/stat, /proc/[pid]/status — процестер мен ағындар
    os.statvfs()    — диск

Ағындар (10-апта): CPU, MEM, DISK үшін жеке жинаушы ағындар іске қосылады.
Олар ортақ `SharedState` объектісіне және ортақ CSV файлына жазады.
Ортақ ресурс threading.Lock арқылы қорғалады — жарыс жағдайы (race condition)
болмайды. demo_race() функциясы Lock-сыз және Lock-пен нәтижені салыстырады.
"""

import csv
import json
import os
import threading
import time

from .logger import log_action

CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100


# ---------------------------------------------------------------- /proc оқу
def read_cpu_times():
    """/proc/stat бірінші жолынан (жалпы_уақыт, бос_уақыт) алу."""
    with open("/proc/stat", "r") as fh:
        parts = fh.readline().split()[1:]
    values = list(map(int, parts))
    idle = values[3] + (values[4] if len(values) > 4 else 0)  # idle + iowait
    return sum(values), idle


def cpu_percent(interval=0.5):
    """Екі өлшем арасындағы CPU жүктемесі (%)."""
    t1, i1 = read_cpu_times()
    time.sleep(interval)
    t2, i2 = read_cpu_times()
    dt = t2 - t1
    return round(100.0 * (1 - (i2 - i1) / dt), 1) if dt else 0.0


def mem_info():
    info = {}
    with open("/proc/meminfo", "r") as fh:
        for line in fh:
            key, val = line.split(":", 1)
            info[key] = int(val.split()[0])  # kB
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", info.get("MemFree", 0))
    used = total - avail
    return {"total_mb": total // 1024, "used_mb": used // 1024, "available_mb": avail // 1024,
            "cached_mb": info.get("Cached", 0) // 1024,
            "percent": round(100.0 * used / total, 1) if total else 0.0}


def disk_info(path="/"):
    st = os.statvfs(path)
    total = st.f_blocks * st.f_frsize
    free = st.f_bavail * st.f_frsize
    used = total - st.f_bfree * st.f_frsize
    return {"path": path, "total_gb": round(total / 1024 ** 3, 2),
            "used_gb": round(used / 1024 ** 3, 2), "free_gb": round(free / 1024 ** 3, 2),
            "percent": round(100.0 * used / (used + free), 1) if (used + free) else 0.0}


def load_avg():
    with open("/proc/loadavg") as fh:
        a, b, c = fh.read().split()[:3]
    return float(a), float(b), float(c)


def list_processes(top=10):
    """Белсенді процестер: PID, атауы, күйі, ағын саны, RSS жады."""
    procs = []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{pid}/status") as fh:
                status = dict(line.split(":", 1) for line in fh if ":" in line)
            with open(f"/proc/{pid}/stat") as fh:
                stat_fields = fh.read().rsplit(")", 1)[1].split()
            cpu_sec = (int(stat_fields[11]) + int(stat_fields[12])) / CLK_TCK
            procs.append({
                "pid": int(pid),
                "name": status.get("Name", "?").strip(),
                "state": status.get("State", "?").strip().split()[0],
                "threads": int(status.get("Threads", "1").strip()),
                "rss_mb": round(int(status.get("VmRSS", "0 kB").split()[0]) / 1024, 1),
                "cpu_sec": round(cpu_sec, 2),
                "uid": int(status.get("Uid", "0").split()[0]),
            })
        except (FileNotFoundError, ProcessLookupError, PermissionError, IndexError, ValueError):
            continue  # процесс аяқталып үлгерді немесе рұқсат жоқ
    procs.sort(key=lambda p: p["rss_mb"], reverse=True)
    return procs[:top], len(procs)


def snapshot(disk_path="/"):
    """Бір сәттік жалпы көрсеткіштер."""
    top, total = list_processes(5)
    return {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "cpu_percent": cpu_percent(0.3),
        "mem": mem_info(),
        "disk": disk_info(disk_path),
        "load": load_avg(),
        "proc_count": total,
        "top": top,
    }


def check_thresholds(sample, thresholds):
    """Шектен асқан көрсеткіштерді тексеру және журналға жазу."""
    alerts = []
    pairs = [("cpu_percent", sample.get("cpu_percent")),
             ("mem_percent", sample.get("mem_percent")),
             ("disk_percent", sample.get("disk_percent"))]
    for key, value in pairs:
        limit = thresholds.get(key)
        if value is not None and limit is not None and value > limit:
            alerts.append(f"{key}={value} > {limit}")
    for a in alerts:
        log_action("monitor.threshold", "WARN", a, level=30)
    return alerts


# ---------------------------------------------------------------- ағындар
class SharedState:
    """Ағындар арасында ортақ күй. Барлық өзгерту Lock ішінде орындалады."""

    def __init__(self, csv_path=None):
        self.lock = threading.Lock()
        self.latest = {}
        self.rows = []
        self.writes = 0
        self.csv_path = csv_path
        if csv_path:
            os.makedirs(os.path.dirname(os.path.abspath(csv_path)), exist_ok=True)
            with open(csv_path, "w", newline="", encoding="utf-8") as fh:
                csv.writer(fh).writerow(["time", "thread", "metric", "value"])

    def record(self, thread_name, metric, value):
        # Критикалық бөлім: ортақ сөздік, тізім және файл бір уақытта бір ағынмен өзгертіледі
        with self.lock:
            ts = time.strftime("%Y-%m-%d %H:%M:%S")
            self.latest[metric] = value
            self.rows.append((ts, thread_name, metric, value))
            self.writes += 1
            if self.csv_path:
                with open(self.csv_path, "a", newline="", encoding="utf-8") as fh:
                    csv.writer(fh).writerow([ts, thread_name, metric, value])


def _collector(state, metric, func, samples, interval, stop_event):
    name = threading.current_thread().name
    for _ in range(samples):
        if stop_event.is_set():
            break
        try:
            state.record(name, metric, func())
        except OSError as exc:
            log_action("monitor.collect", "FAIL", f"{metric}: {exc}")
        stop_event.wait(interval)


def run_threaded(samples=5, interval=1.0, thresholds=None, disk_path="/",
                 csv_path=None, json_path=None):
    """Үш жинаушы ағынды қатар іске қосу."""
    state = SharedState(csv_path)
    stop = threading.Event()
    collectors = {
        "cpu_percent": lambda: cpu_percent(0.2),
        "mem_percent": lambda: mem_info()["percent"],
        "disk_percent": lambda: disk_info(disk_path)["percent"],
        "load1": lambda: load_avg()[0],
    }
    threads = [threading.Thread(target=_collector, name=f"collector-{m}",
                                args=(state, m, f, samples, interval, stop), daemon=True)
               for m, f in collectors.items()]
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        stop.set()
    elapsed = time.perf_counter() - t0
    alerts = check_thresholds(state.latest, thresholds or {})
    result = {"elapsed_sec": round(elapsed, 2), "threads": len(threads),
              "records": state.writes, "latest": state.latest, "alerts": alerts}
    if json_path:
        os.makedirs(os.path.dirname(os.path.abspath(json_path)), exist_ok=True)
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump({"summary": result, "rows": state.rows}, fh, ensure_ascii=False, indent=2)
    return result


# ---------------------------------------------------------------- жарыс жағдайы
def demo_race(n_threads=8, iterations=200000):
    """Ортақ санауышты Lock-сыз және Lock-пен арттыру.

    `counter += 1` атомарлы емес: оқу → қосу → жазу. Ағындар ауысқанда
    жаңартулар жоғалады. Python 3.13 GIL болса да, жоғалу ықтималдығын
    арттыру үшін оқу мен жазу арасында ағын ауысуына мүмкіндік береміз.
    """
    expected = n_threads * iterations

    def unsafe_worker(box):
        for i in range(iterations):
            v = box[0]
            if i % 1000 == 0:
                time.sleep(0)       # ағын ауысуын туғызу
            box[0] = v + 1

    def safe_worker(box, lock):
        for i in range(iterations):
            with lock:
                v = box[0]
                if i % 1000 == 0:
                    time.sleep(0)
                box[0] = v + 1

    results = {}
    for label, target, extra in [("Lock-сыз", unsafe_worker, ()),
                                 ("Lock-пен", safe_worker, (threading.Lock(),))]:
        box = [0]
        threads = [threading.Thread(target=target, args=(box, *extra)) for _ in range(n_threads)]
        t0 = time.perf_counter()
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        results[label] = {"result": box[0], "expected": expected,
                          "lost": expected - box[0],
                          "sec": round(time.perf_counter() - t0, 3)}
    return results


# ---------------------------------------------------------------- CLI
def run(mode="snapshot", cfg=None, out=None, samples=None):
    cfg = cfg or {}
    mcfg = cfg.get("monitor", {})
    thresholds = mcfg.get("thresholds", {})
    disk_path = mcfg.get("disk_path", "/")
    try:
        if mode == "snapshot":
            s = snapshot(disk_path)
            print(f"Уақыт: {s['time']}")
            print(f"CPU: {s['cpu_percent']}%   Load avg: {s['load']}")
            m = s["mem"]
            print(f"Жад: {m['used_mb']}/{m['total_mb']} MB ({m['percent']}%), "
                  f"Page Cache: {m['cached_mb']} MB")
            d = s["disk"]
            print(f"Диск {d['path']}: {d['used_gb']}/{d['total_gb']} GB ({d['percent']}%)")
            print(f"Процестер саны: {s['proc_count']}\nЖадты көп қолданатын процестер:")
            print(f"  {'PID':>6} {'АТАУЫ':<18} {'КҮЙІ':<5} {'АҒЫН':>5} {'RSS MB':>7} {'CPU с':>7}")
            for p in s["top"]:
                print(f"  {p['pid']:>6} {p['name']:<18.18} {p['state']:<5} {p['threads']:>5} "
                      f"{p['rss_mb']:>7} {p['cpu_sec']:>7}")
            alerts = check_thresholds({"cpu_percent": s["cpu_percent"],
                                       "mem_percent": m["percent"],
                                       "disk_percent": d["percent"]}, thresholds)
            print("Шектен асу: " + (", ".join(alerts) if alerts else "жоқ"))
            if out:
                os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
                with open(out, "w", encoding="utf-8") as fh:
                    json.dump(s, fh, ensure_ascii=False, indent=2)
                print(f"JSON сақталды: {out}")
            log_action("monitor.snapshot", "WARN" if alerts else "OK",
                       f"cpu={s['cpu_percent']} mem={m['percent']} disk={d['percent']}")
        elif mode == "threads":
            n = samples or mcfg.get("samples", 5)
            csv_path = out or "reports/monitor.csv"
            res = run_threaded(samples=n, interval=mcfg.get("interval_sec", 1.0),
                               thresholds=thresholds, disk_path=disk_path,
                               csv_path=csv_path, json_path=csv_path.rsplit(".", 1)[0] + ".json")
            print(f"{res['threads']} ағын, {res['records']} жазба, {res['elapsed_sec']} с")
            print(f"Соңғы мәндер: {res['latest']}")
            print("Шектен асу: " + (", ".join(res["alerts"]) if res["alerts"] else "жоқ"))
            print(f"CSV: {csv_path}")
            log_action("monitor.threads", "OK", f"threads={res['threads']} records={res['records']}")
        elif mode == "race":
            res = demo_race()
            for label, r in res.items():
                print(f"{label:<9}: нәтиже={r['result']:>8}  күтілген={r['expected']}  "
                      f"жоғалған={r['lost']:>7}  уақыт={r['sec']} с")
            log_action("monitor.race", "OK",
                       f"unsafe_lost={res['Lock-сыз']['lost']} safe_lost={res['Lock-пен']['lost']}")
        else:
            print(f"[ҚАТЕ] Белгісіз режим: {mode}")
            return 2
    except OSError as exc:
        log_action(f"monitor.{mode}", "FAIL", str(exc))
        print(f"[ҚАТЕ] {exc}")
        return 2
    return 0
