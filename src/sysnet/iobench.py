"""Енгізу/шығару режимдері және буферлеу тәжірибесі (9-апта).

Салыстырылатын тәсілдер (бірдей көлемдегі деректі ұсақ блоктармен жазу):
  1. unbuffered_syscall — os.write() әр блок үшін жеке жүйелік шақыру
  2. unbuffered_open    — open(..., buffering=0): Python буфері жоқ
  3. buffered           — open(..., 'wb'): әдепкі буфер (8 KiB шамасында)
  4. buffered_large     — open(..., buffering=1 MiB)
  5. buffered_fsync     — буферленген жазу + соңында os.fsync() (дискіге міндетті жазу)

Ескерту: барлық режимдерде деректер алдымен ядроның Page Cache-не түседі;
fsync оны дискіге итереді. Сондықтан fsync-сіз нәтижелер негізінен
жүйелік шақырулар санына тәуелді.
"""

import json
import os
import tempfile
import time

from .logger import log_action


def _bench(label, func, path, repeats):
    times = []
    for _ in range(repeats):
        if os.path.exists(path):
            os.remove(path)
        t0 = time.perf_counter()
        func(path)
        times.append(time.perf_counter() - t0)
    return {"mode": label, "best_sec": min(times), "avg_sec": sum(times) / len(times)}


def run_benchmark(total_bytes=4 * 1024 * 1024, block=64, repeats=3, workdir=None):
    """Бірдей деректі әр түрлі режимдерде жазып, уақытты өлшеу."""
    workdir = workdir or tempfile.gettempdir()
    path = os.path.join(workdir, f"sysnet_io_{os.getpid()}.bin")
    chunk = b"x" * block
    count = total_bytes // block

    def unbuffered_syscall(p):
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            for _ in range(count):
                os.write(fd, chunk)
        finally:
            os.close(fd)

    def unbuffered_open(p):
        with open(p, "wb", buffering=0) as fh:
            for _ in range(count):
                fh.write(chunk)

    def buffered(p):
        with open(p, "wb") as fh:
            for _ in range(count):
                fh.write(chunk)

    def buffered_large(p):
        with open(p, "wb", buffering=1024 * 1024) as fh:
            for _ in range(count):
                fh.write(chunk)

    def buffered_fsync(p):
        with open(p, "wb") as fh:
            for _ in range(count):
                fh.write(chunk)
            fh.flush()
            os.fsync(fh.fileno())

    results = [
        _bench("unbuffered os.write", unbuffered_syscall, path, repeats),
        _bench("unbuffered open(buffering=0)", unbuffered_open, path, repeats),
        _bench("buffered open() default", buffered, path, repeats),
        _bench("buffered 1 MiB", buffered_large, path, repeats),
        _bench("buffered + fsync", buffered_fsync, path, repeats),
    ]

    # Оқу режимдері: бүкіл файл бір рет / жол-жолмен / блокпен
    read_results = []
    with open(path, "rb") as fh:
        fh.read()  # Page Cache-ті «жылыту»
    for label, reader in [
        ("read() бүкіл файл", lambda p: open(p, "rb").read()),
        ("read(64) блоктар", lambda p: _read_blocks(p, 64)),
        ("read(64 KiB) блоктар", lambda p: _read_blocks(p, 65536)),
    ]:
        t0 = time.perf_counter()
        reader(path)
        read_results.append({"mode": label, "sec": time.perf_counter() - t0})

    os.remove(path)
    base = results[0]["best_sec"]
    for r in results:
        r["speedup_vs_unbuffered"] = round(base / r["best_sec"], 1) if r["best_sec"] else None
        r["syscalls_approx"] = count if "unbuffered" in r["mode"] else None
    return {"total_bytes": total_bytes, "block": block, "writes": count,
            "write": results, "read": read_results}


def _read_blocks(path, size):
    with open(path, "rb", buffering=0) as fh:
        while fh.read(size):
            pass


def format_results(res):
    lines = [f"Дерек көлемі: {res['total_bytes'] // 1024} KiB, блок: {res['block']} B, "
             f"жазу операциялары: {res['writes']}",
             f"{'РЕЖИМ':<32} {'ЕҢ ЖАҚСЫ, с':>12} {'ОРТАША, с':>10} {'ЖЫЛДАМДЫҚ':>10}"]
    for r in res["write"]:
        lines.append(f"{r['mode']:<32} {r['best_sec']:>12.4f} {r['avg_sec']:>10.4f} "
                     f"{r['speedup_vs_unbuffered']:>9}x")
    lines.append("\nОҚУ (Page Cache жылытылған):")
    for r in res["read"]:
        lines.append(f"  {r['mode']:<28} {r['sec']:.4f} с")
    return "\n".join(lines)


def run(out=None, size_mb=4, block=64):
    try:
        res = run_benchmark(total_bytes=int(size_mb * 1024 * 1024), block=block)
    except OSError as exc:
        log_action("io.bench", "FAIL", str(exc))
        print(f"[ҚАТЕ] {exc}")
        return 2
    print(format_results(res))
    if out:
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(res, fh, ensure_ascii=False, indent=2)
        print(f"\nНәтиже сақталды: {out}")
    best = max(res["write"], key=lambda r: r["speedup_vs_unbuffered"])
    log_action("io.bench", "OK", f"size={size_mb}MB block={block} best={best['mode']} "
                                 f"x{best['speedup_vs_unbuffered']}")
    return 0
