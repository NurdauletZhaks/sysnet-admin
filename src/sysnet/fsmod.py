"""Файлдық жүйе модулі (8-апта).

Каталогты рекурсивті қарап шығып, әр объект үшін мыналарды анықтайды:
түрі, өлшемі, иесі, тобы, құқықтары (символдық және сандық),
inode, сілтеме саны және соңғы өзгерту уақыты.

Нәтиже мәтіндік кесте, CSV немесе JSON түрінде reports/ каталогына сақталады.
os.lstat() қолданылады: символдық сілтеме нысанаға емес, өзіне қаралады
(VFS деңгейінде inode метадеректері оқылады).
"""

import csv
import grp
import json
import os
import pwd
import stat
import time

from .logger import log_action

# stat.S_IFMT мәні бойынша файл түрін анықтау кестесі
FILE_TYPES = [
    (stat.S_ISDIR, "каталог"),
    (stat.S_ISREG, "қарапайым файл"),
    (stat.S_ISLNK, "символдық сілтеме"),
    (stat.S_ISCHR, "символдық құрылғы"),
    (stat.S_ISBLK, "блоктық құрылғы"),
    (stat.S_ISFIFO, "FIFO (атаулы арна)"),
    (stat.S_ISSOCK, "сокет"),
]


def file_type(mode):
    """st_mode бойынша файл түрінің атауын қайтару."""
    for check, name in FILE_TYPES:
        if check(mode):
            return name
    return "белгісіз"


def owner_name(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def group_name(gid):
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def human_size(num):
    """Байтты оқуға ыңғайлы түрге айналдыру: 1536 -> '1.5K'."""
    for unit in ["B", "K", "M", "G", "T"]:
        if num < 1024:
            return f"{num:.0f}{unit}" if unit == "B" else f"{num:.1f}{unit}"
        num /= 1024
    return f"{num:.1f}P"


def describe(path):
    """Бір файлдың метадеректерін сөздік түрінде қайтару."""
    st = os.lstat(path)
    return {
        "path": path,
        "type": file_type(st.st_mode),
        "size": st.st_size,
        "size_h": human_size(st.st_size),
        "owner": owner_name(st.st_uid),
        "group": group_name(st.st_gid),
        "mode": stat.filemode(st.st_mode),          # мысалы: -rw-r--r--
        "octal": oct(stat.S_IMODE(st.st_mode))[2:].zfill(4),  # мысалы: 0644
        "inode": st.st_ino,
        "links": st.st_nlink,
        "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
    }


def scan(root, max_depth=None, max_entries=10000):
    """Каталогты рекурсивті қарау.

    Қол жеткізу тыйым салынған каталогтар өткізіліп, errors тізіміне жазылады —
    бағдарлама тоқтап қалмайды.
    Қайтарады: (entries, errors)
    """
    if not os.path.exists(root):
        raise FileNotFoundError(f"Жол табылмады: {root}")
    root = os.path.abspath(root)
    entries, errors = [], []

    def onerror(exc):
        errors.append(f"{exc.filename}: {exc.strerror}")

    try:
        entries.append(describe(root))
    except PermissionError as exc:
        errors.append(f"{root}: {exc.strerror}")
        return entries, errors

    if not os.path.isdir(root):
        return entries, errors

    base_depth = root.rstrip(os.sep).count(os.sep)
    for dirpath, dirnames, filenames in os.walk(root, onerror=onerror, followlinks=False):
        depth = dirpath.rstrip(os.sep).count(os.sep) - base_depth
        if max_depth is not None and depth >= max_depth:
            dirnames[:] = []  # тереңірек түспейміз
        for name in sorted(dirnames) + sorted(filenames):
            full = os.path.join(dirpath, name)
            try:
                entries.append(describe(full))
            except (PermissionError, FileNotFoundError) as exc:
                errors.append(f"{full}: {exc.strerror}")
            if len(entries) >= max_entries:
                errors.append(f"Шектеу: {max_entries} жазбадан кейін тоқтатылды")
                return entries, errors
    return entries, errors


def summary(entries):
    """Түрлер бойынша статистика және жалпы өлшем."""
    by_type = {}
    total = 0
    for e in entries:
        by_type[e["type"]] = by_type.get(e["type"], 0) + 1
        if e["type"] == "қарапайым файл":
            total += e["size"]
    return {"count": len(entries), "by_type": by_type, "total_size": total,
            "total_size_h": human_size(total)}


def format_table(entries, limit=None):
    """ls -l тәрізді мәтіндік кесте."""
    rows = entries if limit is None else entries[:limit]
    lines = [f"{'ҚҰҚЫҚ':<11} {'OCT':<5} {'ИЕСІ':<9} {'ТОБЫ':<9} {'ӨЛШЕМ':>7} "
             f"{'ӨЗГЕРТІЛДІ':<19} {'ТҮРІ':<18} ЖОЛ"]
    for e in rows:
        lines.append(f"{e['mode']:<11} {e['octal']:<5} {e['owner']:<9.9} {e['group']:<9.9} "
                     f"{e['size_h']:>7} {e['mtime']:<19} {e['type']:<18} {e['path']}")
    return "\n".join(lines)


def save_report(entries, errors, out_path, fmt="txt"):
    """Есепті txt / csv / json форматында сақтау."""
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    if fmt == "json":
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump({"summary": summary(entries), "entries": entries, "errors": errors},
                      fh, ensure_ascii=False, indent=2)
    elif fmt == "csv":
        with open(out_path, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(entries[0].keys()) if entries else ["path"])
            writer.writeheader()
            writer.writerows(entries)
    else:
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(format_table(entries) + "\n\n")
            s = summary(entries)
            fh.write(f"Барлығы: {s['count']} объект, файлдар көлемі {s['total_size_h']}\n")
            for t, n in s["by_type"].items():
                fh.write(f"  {t}: {n}\n")
            if errors:
                fh.write("\nҚателер:\n" + "\n".join("  " + e for e in errors) + "\n")
    return out_path


def run(path, out=None, fmt="txt", max_depth=None, show=20):
    """CLI үшін кіру нүктесі."""
    try:
        entries, errors = scan(path, max_depth=max_depth)
    except FileNotFoundError as exc:
        log_action("fs.scan", "FAIL", str(exc))
        print(f"[ҚАТЕ] {exc}")
        return 2
    print(format_table(entries, limit=show))
    if len(entries) > show:
        print(f"... (тағы {len(entries) - show} жазба есепте)")
    s = summary(entries)
    print(f"\nБарлығы: {s['count']} объект; файлдар көлемі: {s['total_size_h']}; "
          f"түрлері: {s['by_type']}")
    if errors:
        print(f"Қол жеткізу қателері: {len(errors)} (мысалы: {errors[0]})")
    if out:
        save_report(entries, errors, out, fmt)
        print(f"Есеп сақталды: {out}")
    log_action("fs.scan", "OK" if not errors else "WARN",
               f"path={path} entries={s['count']} errors={len(errors)} out={out}")
    return 0
