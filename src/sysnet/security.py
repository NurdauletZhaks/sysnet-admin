"""Қауіпсіздік аудиті модулі (15-апта).

Тексерілетін нәрселер:
  * /etc/passwd — UID=0 пайдаланушылар (root-тан басқасы — ҚАУІПТІ),
    кіру shell-і бар пайдаланушылар, бос құпиясөз өрісі;
  * /etc/shadow — оқу рұқсаты болса, құпиясөзі жоқ есептік жазбалар
    (рұқсат жоқ болса — DENIED ретінде есепке жазылады);
  * /etc/group — sudo / wheel / admin топ мүшелері; /etc/sudoers оқылуы;
  * маңызды файлдардың құқықтары (/etc/passwd 644, /etc/shadow 640/600 т.б.);
  * берілген каталогтарда: world-writable файлдар (o+w), sticky bit-сіз
    world-writable каталогтар, SUID/SGID файлдар, 777 құқықтар,
    иесі жоқ (orphan) файлдар.

rwx → сан: r=4, w=2, x=1; мысалы rwxr-x--- = 750.
"""

import grp
import json
import os
import pwd
import stat

from .logger import log_action

# Маңызды файлдар үшін ең көп рұқсат етілген құқық
CRITICAL_FILES = {
    "/etc/passwd": 0o644,
    "/etc/group": 0o644,
    "/etc/shadow": 0o640,
    "/etc/gshadow": 0o640,
    "/etc/sudoers": 0o440,
    "/etc/ssh/sshd_config": 0o644,
}
NOLOGIN_SHELLS = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false")
ADMIN_GROUPS = ("sudo", "wheel", "admin", "root")


def rwx_to_octal(perm):
    """'rwxr-x---' -> '750'. Арнайы биттер (s, t) ескеріледі."""
    if len(perm) == 10:
        perm = perm[1:]
    if len(perm) != 9:
        raise ValueError("9 таңбалы rwx жолы күтілді")
    special, digits = 0, []
    for i in range(3):
        trio = perm[i * 3:i * 3 + 3]
        val = (4 if trio[0] == "r" else 0) + (2 if trio[1] == "w" else 0)
        if trio[2] in "xst":
            val += 1
        if trio[2] in "sStT":
            special += (4, 2, 1)[i]
        digits.append(str(val))
    return (str(special) if special else "") + "".join(digits)


def octal_to_rwx(octal):
    """'750' -> 'rwxr-x---'."""
    mode = int(str(octal), 8)
    return stat.filemode(mode | stat.S_IFREG)[1:]


def audit_users():
    findings, users = [], []
    for p in pwd.getpwall():
        can_login = p.pw_shell not in NOLOGIN_SHELLS and bool(p.pw_shell)
        users.append({"name": p.pw_name, "uid": p.pw_uid, "gid": p.pw_gid,
                      "home": p.pw_dir, "shell": p.pw_shell, "login": can_login})
        if p.pw_uid == 0 and p.pw_name != "root":
            findings.append(("HIGH", f"root-тан басқа UID=0 пайдаланушы: {p.pw_name}"))
        if p.pw_passwd == "":
            findings.append(("HIGH", f"/etc/passwd ішінде құпиясөз өрісі бос: {p.pw_name}"))
    # /etc/shadow — тек root оқи алады
    shadow_status = "OK"
    try:
        with open("/etc/shadow") as fh:
            for line in fh:
                parts = line.split(":")
                if len(parts) > 1 and parts[1] == "":
                    findings.append(("HIGH", f"құпиясөзсіз есептік жазба: {parts[0]}"))
    except PermissionError:
        shadow_status = "DENIED"
        findings.append(("INFO", "/etc/shadow оқуға рұқсат жоқ (root емес) — тексеру өткізілді"))
    except FileNotFoundError:
        shadow_status = "MISSING"
    return users, findings, shadow_status


def audit_groups():
    findings, admins = [], {}
    for g in grp.getgrall():
        if g.gr_name in ADMIN_GROUPS:
            members = list(g.gr_mem)
            # Негізгі тобы осы топ болатын пайдаланушылар
            members += [p.pw_name for p in pwd.getpwall()
                        if p.pw_gid == g.gr_gid and p.pw_name not in members]
            admins[g.gr_name] = members
            for m in members:
                if g.gr_name != "root":
                    findings.append(("MEDIUM", f"'{m}' пайдаланушысы әкімшілік '{g.gr_name}' тобында"))
    sudoers = "/etc/sudoers"
    if os.path.exists(sudoers):
        if os.access(sudoers, os.R_OK) and os.geteuid() != 0:
            findings.append(("HIGH", "/etc/sudoers қарапайым пайдаланушыға оқылады"))
        try:
            with open(sudoers) as fh:
                for line in fh:
                    if "NOPASSWD" in line and not line.lstrip().startswith("#"):
                        findings.append(("MEDIUM", f"sudoers: құпиясөзсіз sudo — {line.strip()}"))
        except PermissionError:
            findings.append(("INFO", "/etc/sudoers оқуға рұқсат жоқ"))
    return admins, findings


def audit_critical_files():
    findings, rows = [], []
    for path, max_mode in CRITICAL_FILES.items():
        try:
            st = os.stat(path)
        except FileNotFoundError:
            continue
        except PermissionError:
            findings.append(("INFO", f"{path}: stat рұқсаты жоқ"))
            continue
        mode = stat.S_IMODE(st.st_mode)
        extra = mode & ~max_mode
        ok = extra == 0
        rows.append({"path": path, "mode": oct(mode)[2:], "max": oct(max_mode)[2:], "ok": ok})
        if not ok:
            findings.append(("HIGH", f"{path}: құқығы {oct(mode)[2:]} (ең көбі {oct(max_mode)[2:]} болуы керек)"))
    return rows, findings


def scan_permissions(paths, max_files=20000):
    """Каталогтардағы қауіпті құқықтарды іздеу."""
    known_uids = {p.pw_uid for p in pwd.getpwall()}
    found = {"world_writable": [], "ww_dir_no_sticky": [], "suid": [], "sgid": [],
             "mode_777": [], "orphan": []}
    denied, checked = 0, 0
    for root in paths:
        if not os.path.exists(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: None):
            # /proc, /sys виртуалды ФЖ — өткізіп жібереміз
            dirnames[:] = [d for d in dirnames if os.path.join(dirpath, d) not in ("/proc", "/sys")]
            for name in dirnames + filenames:
                full = os.path.join(dirpath, name)
                try:
                    st = os.lstat(full)
                except (PermissionError, FileNotFoundError):
                    denied += 1
                    continue
                checked += 1
                if stat.S_ISLNK(st.st_mode):
                    continue
                m = st.st_mode
                perm = stat.S_IMODE(m)
                if perm & stat.S_IWOTH:
                    if stat.S_ISDIR(m):
                        if not m & stat.S_ISVTX:
                            found["ww_dir_no_sticky"].append(full)
                    else:
                        found["world_writable"].append(full)
                if perm & 0o777 == 0o777 and not stat.S_ISDIR(m):
                    found["mode_777"].append(full)
                if m & stat.S_ISUID and stat.S_ISREG(m):
                    found["suid"].append(full)
                if m & stat.S_ISGID and stat.S_ISREG(m):
                    found["sgid"].append(full)
                if st.st_uid not in known_uids:
                    found["orphan"].append(full)
                if checked >= max_files:
                    return found, checked, denied
    return found, checked, denied


def run_audit(paths, max_files=20000, out=None):
    users, f_users, shadow = audit_users()
    admins, f_groups = audit_groups()
    crit_rows, f_crit = audit_critical_files()
    found, checked, denied = scan_permissions(paths, max_files)
    findings = f_users + f_groups + f_crit
    labels = {"world_writable": ("HIGH", "барлығына жазуға ашық файл"),
              "ww_dir_no_sticky": ("HIGH", "sticky bit-сіз world-writable каталог"),
              "mode_777": ("HIGH", "777 құқықты файл"),
              "suid": ("MEDIUM", "SUID файл"),
              "sgid": ("LOW", "SGID файл"),
              "orphan": ("LOW", "иесі жоқ файл")}
    for key, items in found.items():
        sev, label = labels[key]
        for item in items[:50]:
            findings.append((sev, f"{label}: {item}"))
    report = {
        "users_total": len(users),
        "login_users": [u for u in users if u["login"]],
        "admin_groups": admins,
        "shadow_access": shadow,
        "critical_files": crit_rows,
        "scan": {"paths": paths, "checked": checked, "denied": denied,
                 "counts": {k: len(v) for k, v in found.items()}},
        "findings": [{"severity": s, "message": m} for s, m in findings],
    }
    if out:
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2)
    return report


def print_audit(report):
    print(f"Пайдаланушылар: {report['users_total']}, жүйеге кіре алатындары: "
          f"{len(report['login_users'])}")
    for u in report["login_users"]:
        print(f"  {u['name']:<12} uid={u['uid']:<6} shell={u['shell']}")
    print(f"Әкімшілік топтар: {report['admin_groups']}")
    print(f"/etc/shadow қол жеткізу: {report['shadow_access']}")
    print("\nМаңызды файлдар:")
    for r in report["critical_files"]:
        print(f"  {r['path']:<22} {r['mode']:>4} (шегі {r['max']}) {'OK' if r['ok'] else 'ҚАУІПТІ'}")
    sc = report["scan"]
    print(f"\nСканерленді: {sc['checked']} объект, рұқсатсыз: {sc['denied']}; {sc['paths']}")
    print(f"Санаттар: {sc['counts']}")
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    fs = sorted(report["findings"], key=lambda f: order[f["severity"]])
    print(f"\nТабылғандар ({len(fs)}):")
    for f in fs[:25]:
        print(f"  [{f['severity']:<6}] {f['message']}")
    if len(fs) > 25:
        print(f"  ... тағы {len(fs) - 25} (толығы JSON есепте)")


def run(paths, max_files=20000, out=None):
    report = run_audit(paths, max_files, out)
    print_audit(report)
    high = sum(1 for f in report["findings"] if f["severity"] == "HIGH")
    if out:
        print(f"\nЕсеп сақталды: {out}")
    log_action("security.audit", "WARN" if high else "OK",
               f"findings={len(report['findings'])} high={high} checked={report['scan']['checked']}")
    return 0
