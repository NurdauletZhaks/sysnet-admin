# SysNet Admin

Linux серверін жүйелік және желілік әкімшілендіруге арналған командалық жол құралы.
«Желілерді жүйелік әкімшілік ету» пәнінің СӨЖ жобасы (8–15 апталар).

## Мүмкіндіктері

| Модуль | Апта | Командасы | Не істейді |
|---|---|---|---|
| Файлдық жүйе | 8 | `fs scan` | Каталогты рекурсивті қарайды: түрі, өлшемі, иесі, тобы, rwx/сандық құқық, mtime; txt/csv/json есеп |
| Енгізу/шығару | 9 | `io bench` | Буферленген және буферленбеген жазуды, fsync-ті, оқу режимдерін салыстырады |
| Мониторинг | 9–10 | `monitor snapshot\|threads\|race` | CPU, RAM, диск, процестер (/proc); 4 ағын + Lock; жарыс жағдайының демонстрациясы; шектен асу журналға |
| IPC | 11 | `ipc pipe`, `ipc fifo-demo` | parent/child pipe және екі жеке процесс арасында FIFO арқылы команда-жауап |
| Желі | 12 | `net server`, `net client` | TCP сервер/клиент, STATUS / FILES / USERS / NET / PING / AUTH / QUIT |
| Диагностика | 13 | `net diag` | IP, маска, шлюз, DNS, MAC, LISTEN порттары, порт тексеру, OSI кестесі |
| Мультиплекстеу | 14 | `net server --backend select\|poll\|auto` | Бір ағында көп клиент, тайм-аут, кенет ажырау (RST), клиент шегі |
| Қауіпсіздік | 15 | `security audit`, `security perm` | UID 0, sudo/wheel, NOPASSWD, /etc/shadow, маңызды файл құқықтары, 777, o+w, SUID/SGID, sticky bit |
| Журнал | бәрі | — | `logs/admin.log`: күн уақыт \| деңгей \| user \| action \| result \| мәлімет |

## Талаптар

* Linux (Ubuntu 22.04+/Debian 12/ кез келген /proc бар дистрибутив)
* Python 3.9+ — **тек стандартты кітапхана**, `pip install` қажет емес
* Скриншот генераторы үшін ғана: `Pillow` (`sudo apt install python3-pil`)

## Орнату

```bash
git clone <репозиторий> sysnet-admin   # немесе архивті ашыңыз
cd sysnet-admin
python3 src/sysnet_admin.py --help
```

## Іске қосу мысалдары

```bash
S="python3 src/sysnet_admin.py"

# 8-апта — файлдық жүйе
$S fs scan /etc --depth 1 --out reports/fs_etc.txt
$S fs scan /var/log --format json --out reports/fs_log.json

# 9-апта — I/O және мониторинг
$S io bench --size 4 --block 64
$S monitor snapshot --out reports/snapshot.json

# 10-апта — ағындар және Lock
$S monitor threads --samples 5          # reports/monitor.csv + .json
$S monitor race                         # Lock-сыз vs Lock-пен

# 11-апта — IPC
$S ipc pipe date whoami "rm -rf /"      # соңғысы ақ тізімде жоқ — бас тартылады
$S ipc fifo-demo hostname id
# немесе екі терминалда:
$S ipc fifo-server            # 1-терминал
$S ipc fifo-client uptime     # 2-терминал

# 12–14-апта — TCP
$S net server --port 5050                    # epoll (auto)
$S net server --port 5050 --backend select   # select()
$S net client STATUS "FILES /etc" USERS      # бір реттік
$S net client                                # интерактивті режим
SYSNET_TOKEN=<құпия> $S net server           # аутентификациямен (токен кодта сақталмайды)

# 13-апта — желі диагностикасы
$S net diag --check 127.0.0.1:5050 127.0.0.1:22

# 15-апта — қауіпсіздік
$S security audit --paths /etc /tmp /home
sudo $S security audit                       # /etc/shadow тексеруі үшін
$S security perm rwxr-x---                   # -> 750
```

## Протокол (12-апта)

Мәтіндік, жолға негізделген, TCP/5050. Сұрау: `КОМАНДА [аргумент]\n`.
Жауап — бір жолдық JSON:

```json
{"status": "OK", "cmd": "PING", "time": "2026-11-26 19:35:22", "data": "PONG"}
{"status": "ERR", "cmd": "FOO", "time": "2026-11-26 19:35:22", "error": "белгісіз команда; HELP қараңыз"}
```

Тексеру үшін `nc 127.0.0.1 5050` те жарайды.

## Тестілеу

```bash
python3 -m unittest discover -s tests -v                    # 28 модульдік/интеграциялық тест
python3 tests/multiclient_test.py --clients 5 --requests 40  # select / poll / epoll жүктеме тесті
bash tests/scenarios.sh                                       # қате сценарийлер (10 жағдай)
python3 tests/make_screenshots.py                             # screenshots/ қайта жасау
```

## Құрылымы

```
sysnet-admin/
├── src/
│   ├── sysnet_admin.py      # CLI кіру нүктесі (argparse)
│   └── sysnet/
│       ├── config.py        # JSON конфигурация, әдепкі мәндер
│       ├── logger.py        # logs/admin.log
│       ├── fsmod.py         # 8-апта
│       ├── iobench.py       # 9-апта
│       ├── monitor.py       # 9–10-апта
│       ├── ipc.py           # 11-апта
│       ├── protocol.py      # 12-апта
│       ├── server.py        # 12, 14-апта
│       ├── client.py        # 12-апта
│       ├── netdiag.py       # 13-апта
│       └── security.py      # 15-апта
├── config/config.json
├── logs/admin.log
├── reports/                 # модульдер жасайтын есептер (txt/csv/json)
├── tests/                   # unittest, жүктеме тесті, сценарийлер, скриншот генераторы
├── screenshots/             # орындалу дәлелдері (PNG + мәтіндік нұсқасы)
├── docs/                    # архитектура схемасы
└── report.docx              # қорытынды есеп
(таныстырылым — Claude Slides-те, .pptx/.pdf ретінде жүктеп алуға болады)
```

## Қауіпсіздік ескертпелері

* Құпиясөз/токен кодта және конфигурацияда жоқ — тек `SYSNET_TOKEN` орта айнымалысы.
* Сервер әдепкіде тек `127.0.0.1`-де тыңдайды; `FILES` командасын `--root` арқылы шектеуге болады.
* IPC тек ақ тізімдегі командаларды `shell=False` режимінде орындайды.
* Әкімшілік командаларды тек тест VM-де орындаңыз.
