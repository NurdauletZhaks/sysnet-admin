#!/usr/bin/env python3
"""Орындалуды дәлелдейтін скриншоттар жасау.

Әр сценарийдің командалары bash-та НАҚТЫ орындалады, шығысы ұсталып,
терминал терезесі түрінде PNG файлға салынады. Әр суретте:
шақыру жолы (prompt + команда), нәтиже және жүйелік уақыт (`date`) көрінеді.

    python3 tests/make_screenshots.py            # барлығы
    python3 tests/make_screenshots.py 04 09      # тек таңдалғандары
"""

import getpass
import os
import socket
import subprocess
import sys
import time

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT = os.path.join(ROOT, "screenshots")
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
FONT_B = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
S = "python3 src/sysnet_admin.py"

SHOTS = [
    ("01_fs_scan_etc", "8-апта: каталогты рекурсивті қарау",
     [f"{S} fs scan /etc --depth 1 --show 14 --out reports/fs_etc.txt"]),
    ("02_fs_types_dev", "8-апта: файл түрлері (құрылғы, сілтеме, FIFO)",
     ["mkdir -p /tmp/demo && cd /tmp/demo && touch file.txt && ln -sf file.txt link && "
      "(mkfifo pipe 2>/dev/null; true) && chmod 640 file.txt && cd - >/dev/null",
      f"{S} fs scan /tmp/demo --show 10",
      f"{S} fs scan /dev --depth 0 --show 8 --format json --out reports/fs_dev.json"]),
    ("03_fs_report_file", "8-апта: сақталған есеп файлы",
     ["ls -l reports/", "tail -n 8 reports/fs_etc.txt"]),
    ("04_io_bench", "9-апта: буферленген / буферленбеген енгізу-шығару",
     [f"{S} io bench --size 4 --block 64"]),
    ("05_monitor_snapshot", "9-апта: ресурстар мониторингі (/proc)",
     [f"{S} monitor snapshot --out reports/snapshot.json"]),
    ("06_threads_race", "10-апта: ағындар, Lock, жарыс жағдайы",
     [f"{S} monitor threads --samples 3", "head -n 6 reports/monitor.csv",
      f"{S} monitor race"]),
    ("07_ipc_pipe", "11-апта: parent/child pipe",
     [f'{S} ipc pipe date whoami uptime "rm -rf /"']),
    ("08_ipc_fifo", "11-апта: екі жеке процесс FIFO арқылы",
     [f'{S} ipc fifo-demo hostname id "cat /etc/shadow"']),
    ("09_tcp_client_server", "12-апта: TCP сервер мен клиент",
     [f"{S} net server --port 5050 --duration 8 > /tmp/srv.log 2>&1 &",
      "sleep 1.5",
      f'{S} net client STATUS "FILES /etc/apt" USERS FOO QUIT',
      "sleep 7; cat /tmp/srv.log"]),
    ("10_net_diag", "13-апта: TCP/IP диагностикасы және OSI",
     [f"{S} net server --port 5050 --duration 4 > /dev/null 2>&1 &", "sleep 1.5",
      f"{S} net diag --check 127.0.0.1:5050 127.0.0.1:22", "sleep 3"]),
    ("11_multiclient", "14-апта: select / poll / epoll — көп клиент",
     ["python3 tests/multiclient_test.py --clients 5 --requests 40 2>/dev/null | grep -v SERVER"]),
    ("12_log_excerpt", "14-апта: журнал үзіндісі (logs/admin.log)",
     ["grep -E 'net.server.(accept|close|cmd)' logs/admin.log | grep -E 'TIMEOUT|RST|FAIL|DENIED|OK' | tail -n 14"]),
    ("13_security_audit", "15-апта: қауіпсіздік аудиті",
     ["mkdir -p /tmp/audit_demo && touch /tmp/audit_demo/bad.sh /tmp/audit_demo/tool && "
      "chmod 777 /tmp/audit_demo/bad.sh && chmod 4755 /tmp/audit_demo/tool && "
      "mkdir -p /tmp/audit_demo/open && chmod 777 /tmp/audit_demo/open",
      f"{S} security audit --paths /etc /tmp/audit_demo",
      f"{S} security perm rwxr-x--- && {S} security perm 4755"]),
    ("14_error_scenarios", "Қате сценарийлер: енгізу, желі, рұқсат",
     ["bash tests/scenarios.sh 2>&1 | grep -E '^(PASS|FAIL|===)'"]),
    ("15_unit_tests", "Барлық модульдік тесттер",
     ["python3 -m unittest discover -s tests 2>&1 | grep -v SERVER | tail -n 4",
      "python3 -m unittest discover -s tests -v 2>&1 | grep -E ' \\.\\.\\. ' | sed 's/(test_sysnet\\.//; s/)//' | head -n 28"]),
]


def run_block(cmds):
    """Командаларды бір bash сессиясында орындап, әрқайсысының шығысын жинау."""
    transcript = []
    for cmd in cmds:
        res = subprocess.run(["bash", "-c", cmd], cwd=ROOT, capture_output=True, text=True,
                             timeout=120)
        out = (res.stdout + res.stderr).rstrip("\n")
        transcript.append((cmd, out))
    return transcript


def render(name, title, transcript, cols=132, max_lines=58):
    user = getpass.getuser()
    host = socket.gethostname()
    prompt = f"{user}@{host}:~/sysnet-admin{'#' if os.geteuid() == 0 else '$'} "
    now = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    lines = [("prompt", prompt + "date"), ("out", time.strftime("%a %b %d %H:%M:%S %Z %Y"))]
    for cmd, out in transcript:
        lines.append(("prompt", prompt + cmd))
        for ln in out.splitlines():
            lines.append(("out", ln))
    if len(lines) > max_lines:
        lines = lines[:max_lines - 1] + [("dim", f"... ({len(lines) - max_lines + 1} жол қысқартылды)")]
    lines.append(("prompt", prompt + "█"))

    font = ImageFont.truetype(FONT, 15)
    fontb = ImageFont.truetype(FONT_B, 15)
    cw = font.getbbox("M")[2]
    lh = 20
    wrapped = []
    for kind, text in lines:
        text = text.replace("\t", "    ")
        while len(text) > cols:
            wrapped.append((kind, text[:cols]))
            text = "  " + text[cols:]
            kind = "out" if kind == "prompt" else kind
        wrapped.append((kind, text))
    width = cw * cols + 40
    height = 44 + lh * len(wrapped) + 24
    img = Image.new("RGB", (width, height), "#1e1f29")
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, width, 32], fill="#2e3040")
    for i, c in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
        d.ellipse([12 + i * 22, 10, 26 + i * 22, 24], fill=c)
    d.text((90, 7), f"{user}@{host}: ~/sysnet-admin — {title}", font=fontb, fill="#d8dae5")
    tw = fontb.getlength(now)
    d.text((width - tw - 14, 7), now, font=fontb, fill="#8be9fd")
    y = 44
    for kind, text in wrapped:
        if kind == "prompt" and "@" in text[:40]:
            p = text[:len(prompt)]
            d.text((20, y), p, font=fontb, fill="#50fa7b")
            d.text((20 + font.getlength(p), y), text[len(prompt):], font=fontb, fill="#f8f8f2")
        else:
            color = "#f8f8f2"
            if kind == "dim":
                color = "#6272a4"
            elif any(k in text for k in ("[ҚАТЕ", "FAIL", "HIGH", "ҚАУІПТІ", "БАС ТАРТЫЛДЫ", "ERR]")):
                color = "#ff6e6e"
            elif any(k in text for k in ("WARN", "MEDIUM", "жабық", "TIMEOUT")):
                color = "#ffb86c"
            elif any(k in text for k in ("PASS", "[OK", " OK", "АШЫҚ", "ok")):
                color = "#9cf0a8"
            d.text((20, y), text, font=font, fill=color)
        y += lh
    path = os.path.join(OUT, name + ".png")
    img.save(path)
    # Мәтіндік нұсқасы — есепке нақты сандарды көшіру үшін
    with open(os.path.join(OUT, name + ".txt"), "w", encoding="utf-8") as fh:
        fh.write(f"# {title} | {now}\n")
        for kind, text in lines:
            fh.write(text + "\n")
    return path


def main():
    os.makedirs(OUT, exist_ok=True)
    selected = sys.argv[1:]
    for name, title, cmds in SHOTS:
        if selected and not any(name.startswith(s) for s in selected):
            continue
        path = render(name, title, run_block(cmds))
        print("сақталды:", os.path.relpath(path, ROOT))


if __name__ == "__main__":
    main()
