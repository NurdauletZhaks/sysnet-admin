#!/usr/bin/env bash
# Қате және шекаралық сценарийлерді тексеру (қате енгізу, желі үзілуі, рұқсат жоқ, шектен асу).
# Іске қосу: bash tests/scenarios.sh   (жоба түбірінен)
set -u
cd "$(dirname "$0")/.."
S="python3 src/sysnet_admin.py"
PASS=0; FAIL=0

check() {  # check "<сипаттама>" <күтілген_exit_code> <команда...>
  local desc="$1" expect="$2"; shift 2
  local out code
  out=$("$@" 2>&1); code=$?
  if [ "$code" -eq "$expect" ]; then status="PASS"; PASS=$((PASS+1)); else status="FAIL"; FAIL=$((FAIL+1)); fi
  printf '%-4s | exit=%-3s (күтілді %-3s) | %s\n' "$status" "$code" "$expect" "$desc"
  echo "$out" | head -3 | sed 's/^/       /'
}

echo "=== Сценарийлер: $(date '+%Y-%m-%d %H:%M:%S') | пайдаланушы: $(whoami) ==="

# 1. Қате енгізу
check "Жоқ каталогты сканерлеу" 2 $S fs scan /no/such/dir
check "Белгісіз модуль (argparse)" 2 $S foo
check "Қате rwx форматы" 2 $S security perm rwx
check "Қате диапазондағы порт" 2 $S net server --port 70000 --duration 1

# 2. Желі үзілуі / сервер жоқ
check "Сервер іске қосылмаған — клиент қосыла алмайды" 3 $S net client --port 5999 PING

# 3. Қол жеткізуге тыйым (қарапайым пайдаланушы атынан)
if [ "$(id -u)" -eq 0 ] && id ubuntu >/dev/null 2>&1; then
  mkdir -p /tmp/sysnet_secret && chmod 700 /tmp/sysnet_secret && touch /tmp/sysnet_secret/data
  check "ubuntu: root-тың жабық каталогы (Permission denied өңделеді)" 0 \
        runuser -u ubuntu -- python3 src/sysnet_admin.py fs scan /tmp/sysnet_secret --out /tmp/fs_denied.txt
  check "ubuntu: /etc/shadow оқу — DENIED ретінде тіркеледі" 0 \
        runuser -u ubuntu -- python3 src/sysnet_admin.py security audit --paths /tmp/sysnet_secret --out /tmp/sec_ubuntu.json
fi

# 4. Шектен асу — төмен шектермен конфигурация
cat > /tmp/sysnet_lowlimits.json <<'EOF'
{"monitor": {"thresholds": {"cpu_percent": -1, "mem_percent": 1, "disk_percent": 1}}}
EOF
check "Шектен асу журналға WARN болып жазылады" 0 $S --config /tmp/sysnet_lowlimits.json monitor snapshot

# 5. Бүлінген конфигурация
echo "{ not json" > /tmp/sysnet_broken.json
check "Бүлінген конфигурация — әдепкі мәндер" 0 $S --config /tmp/sysnet_broken.json security perm 755

# 6. Рұқсатсыз IPC командасы
check "IPC ақ тізімнен тыс команда бұғатталады" 0 $S ipc pipe "rm -rf /tmp/x"

echo "=== Нәтиже: PASS=$PASS FAIL=$FAIL ==="
[ "$FAIL" -eq 0 ]
