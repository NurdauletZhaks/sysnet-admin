"""TCP/IP желі диагностикасы (13-апта).

Сыртқы утилиталарсыз (ip, ifconfig, ss қажет емес) ядро интерфейстерін қолданады:
    /proc/net/dev     — интерфейстер мен трафик санауыштары
    ioctl SIOCGIFADDR / SIOCGIFNETMASK / SIOCGIFHWADDR — IPv4 мекенжай, маска, MAC
    /proc/net/route   — әдепкі шлюз
    /proc/net/tcp(6)  — тыңдалып тұрған (LISTEN) TCP порттары
    /etc/resolv.conf  — DNS серверлері
    socket.connect_ex — портты тексеру
"""

import fcntl
import ipaddress
import socket
import struct

from .logger import log_action

SIOCGIFADDR = 0x8915
SIOCGIFNETMASK = 0x891B
SIOCGIFHWADDR = 0x8927

TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
              "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
              "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}

# Қолданба құрамдас бөліктерінің OSI және TCP/IP деңгейлеріне сәйкестігі
OSI_MAPPING = [
    ("7 Қолданбалы", "Қолданбалы", "SysNet протоколы: STATUS/FILES/USERS/NET, JSON жауап"),
    ("6 Ұсыну", "Қолданбалы", "UTF-8 кодтау, JSON сериализациясы"),
    ("5 Сеанстық", "Қолданбалы", "AUTH, тайм-аут, QUIT — сеанс өмірі"),
    ("4 Тасымалдау", "Тасымалдау", "TCP, порт 5050, socket(AF_INET, SOCK_STREAM)"),
    ("3 Желілік", "Интернет", "IPv4 (127.0.0.1 / интерфейс IP), маршрут, шлюз"),
    ("2 Арналық", "Желіге қол жеткізу", "Ethernet/loopback, MAC мекенжай"),
    ("1 Физикалық", "Желіге қол жеткізу", "NIC / виртуалды адаптер (VM)"),
]


def _ioctl(ifname, req):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        return fcntl.ioctl(s.fileno(), req, struct.pack("256s", ifname[:15].encode()))


def interface_ipv4(ifname):
    """Интерфейстің IPv4 мекенжайы мен маскасы; IP жоқ болса (None, None)."""
    try:
        ip = socket.inet_ntoa(_ioctl(ifname, SIOCGIFADDR)[20:24])
        mask = socket.inet_ntoa(_ioctl(ifname, SIOCGIFNETMASK)[20:24])
        return ip, mask
    except OSError:
        return None, None


def interface_mac(ifname):
    try:
        raw = _ioctl(ifname, SIOCGIFHWADDR)[18:24]
        return ":".join(f"{b:02x}" for b in raw)
    except OSError:
        return None


def interfaces():
    """Интерфейстер тізімі: аты, IP, маска, CIDR, желі, MAC, RX/TX байт."""
    result = []
    with open("/proc/net/dev") as fh:
        lines = fh.readlines()[2:]
    for line in lines:
        name, data = line.split(":", 1)
        name = name.strip()
        fields = data.split()
        ip, mask = interface_ipv4(name)
        entry = {"name": name, "ip": ip, "mask": mask, "mac": interface_mac(name),
                 "rx_bytes": int(fields[0]), "tx_bytes": int(fields[8])}
        if ip and mask:
            net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
            entry["cidr"] = f"{ip}/{net.prefixlen}"
            entry["network"] = str(net)
        result.append(entry)
    return result


def default_gateway():
    """/proc/net/route ішінен Destination=00000000 жолын табу."""
    try:
        with open("/proc/net/route") as fh:
            next(fh)
            for line in fh:
                f = line.split()
                if f[1] == "00000000" and int(f[3], 16) & 2:   # RTF_GATEWAY
                    gw = socket.inet_ntoa(struct.pack("<L", int(f[2], 16)))
                    return {"iface": f[0], "gateway": gw}
    except (FileNotFoundError, StopIteration):
        pass
    return None


def dns_servers():
    servers = []
    try:
        with open("/etc/resolv.conf") as fh:
            for line in fh:
                if line.startswith("nameserver"):
                    servers.append(line.split()[1])
    except FileNotFoundError:
        pass
    return servers


def _hex_to_addr(hexaddr, v6=False):
    ip_hex, port_hex = hexaddr.split(":")
    port = int(port_hex, 16)
    if not v6:
        ip = socket.inet_ntoa(struct.pack("<L", int(ip_hex, 16)))
    else:
        raw = bytes.fromhex(ip_hex)
        raw = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
        ip = socket.inet_ntop(socket.AF_INET6, raw)
    return ip, port


def tcp_sockets(state_filter="0A"):
    """Ядро кестесінен TCP сокеттері (әдепкі — тек LISTEN)."""
    out = []
    for path, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        try:
            with open(path) as fh:
                next(fh)
                for line in fh:
                    f = line.split()
                    if state_filter and f[3] != state_filter:
                        continue
                    lip, lport = _hex_to_addr(f[1], v6)
                    rip, rport = _hex_to_addr(f[2], v6)
                    out.append({"proto": "tcp6" if v6 else "tcp", "local": f"{lip}:{lport}",
                                "port": lport, "remote": f"{rip}:{rport}",
                                "state": TCP_STATES.get(f[3], f[3]), "uid": int(f[7])})
        except FileNotFoundError:
            continue
    return sorted(out, key=lambda x: x["port"])


def check_port(host, port, timeout=1.0):
    """TCP порты ашық па? connect_ex 0 қайтарса — ашық."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (ConnectionRefusedError, socket.timeout, OSError):
        return False


def full_report():
    return {"hostname": socket.gethostname(), "interfaces": interfaces(),
            "gateway": default_gateway(), "dns": dns_servers(),
            "listening": tcp_sockets("0A")}


def print_report(ports_to_check=None):
    rep = full_report()
    print(f"Хост атауы: {rep['hostname']}")
    print(f"\n{'ИНТЕРФЕЙС':<10} {'IPv4':<16} {'МАСКА':<16} {'ЖЕЛІ':<18} {'MAC':<18} {'RX':>10} {'TX':>10}")
    for i in rep["interfaces"]:
        print(f"{i['name']:<10} {str(i['ip']):<16} {str(i['mask']):<16} "
              f"{str(i.get('network')):<18} {str(i['mac']):<18} {i['rx_bytes']:>10} {i['tx_bytes']:>10}")
    gw = rep["gateway"]
    print(f"\nӘдепкі шлюз: {gw['gateway'] + ' (' + gw['iface'] + ')' if gw else 'анықталмады'}")
    print(f"DNS: {', '.join(rep['dns']) or 'жоқ'}")
    print("\nТыңдалып тұрған TCP порттары (LISTEN):")
    if not rep["listening"]:
        print("  жоқ")
    for s in rep["listening"]:
        print(f"  {s['proto']:<5} {s['local']:<28} uid={s['uid']}")
    if ports_to_check:
        print("\nПорттарды тексеру:")
        for hp in ports_to_check:
            host, _, port = hp.rpartition(":")
            host = host or "127.0.0.1"
            try:
                state = "АШЫҚ" if check_port(host, int(port)) else "жабық"
            except ValueError:
                state = "қате формат"
            print(f"  {host}:{port} — {state}")
    print("\nOSI / TCP-IP сәйкестігі:")
    print(f"  {'OSI':<14} {'TCP/IP':<20} SysNet Admin-де")
    for osi, tcpip, ours in OSI_MAPPING:
        print(f"  {osi:<14} {tcpip:<20} {ours}")
    log_action("net.diag", "OK", f"ifaces={len(rep['interfaces'])} listen={len(rep['listening'])} "
                                 f"gw={gw['gateway'] if gw else None}")
    return rep
