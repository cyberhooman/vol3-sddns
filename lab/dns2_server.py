"""Runs inside the lab machine, in a network of its own: a DNS server, an mDNS neighbour and an LLMNR neighbour.
Every reply goes to a log with the kernel's time, that is the list of right answers. All names and addresses are example ones."""
import ipaddress, json, selectors, socket, struct, sys, time
N = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "DNAME": 39, "SVCB": 64, "HTTPS": 65, "CAA": 257, "TYPE731": 731, "ANY": 255}
zone, log = json.load(open(sys.argv[1])), open(sys.argv[2], "a", buffering=1)


def wire(name):  # "a\\.b.example" -> labels, \\ddd and \\. as systemd writes them
    out, label, i = b"", b"", 0
    while i < len(name):
        if name[i] == "\\" and name[i + 1].isdigit(): label += bytes([int(name[i + 1: i + 4])]); i += 4
        elif name[i] == "\\": label += name[i + 1].encode(); i += 2
        elif name[i] == ".": out += bytes([len(label)]) + label if label else b""; label = b""; i += 1
        else: label += name[i].encode(); i += 1
    return out + (bytes([len(label)]) + label if label else b"") + b"\0"


def rdata(kind, value):
    w = value.split() if isinstance(value, str) else value
    if kind in ("A", "AAAA"): return ipaddress.ip_address(value).packed
    if kind in ("CNAME", "NS", "PTR", "DNAME"): return wire(value)
    if kind == "MX": return struct.pack(">H", int(w[0])) + wire(w[1])
    if kind == "SRV": return struct.pack(">3H", *map(int, w[:3])) + wire(w[3])
    if kind == "SOA": return wire(w[0]) + wire(w[1]) + struct.pack(">5I", *map(int, w[2:]))
    if kind == "TXT": return b"".join(bytes([len(t)]) + t.encode("latin-1") for t in value)
    return bytes.fromhex(value)  # everything else is given as it goes over the network


def record(name, kind, ttl, value, question=None, flush=0):
    data = rdata(kind, value)
    return (b"\xc0\x0c" if name == question else wire(name)) + struct.pack(">HHIH", N[kind], 1 | flush, ttl, len(data)) + data


def note(server, rcode, question, sections, how):
    log.write(json.dumps({"t": time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000, "server": server, "rcode": rcode, "question": question, "sections": sections, "how": how}) + "\n")


def text_name(packet, at):
    out = []
    while size := packet[at]:
        out.append("".join(chr(c) if chr(c).isalnum() and c < 128 or c in b"-_" else "\\" + chr(c) if c in b".\\" else f"\\{c:03}" for c in packet[at + 1: at + 1 + size])); at += size + 1
    return ".".join(out) or ".", at + 1


def answer(query, server, tcp):
    name, at = text_name(query, 12); kind, _ = struct.unpack(">HH", query[at: at + 4]); low = name.lower()
    found = zone.get(low) or (zone["*bulk"] if low.endswith(".bulk.example.com") else None) or {}
    kinds = {v: k for k, v in N.items()}; key = kinds.get(kind, f"TYPE{kind}")
    if low.endswith(".bulk.example.com") and key == "A": n = int(low[1:4]); found = {"A": [0, [[None, "A", 3000 + n, f"198.18.{n // 250}.{n % 250 + 1}"]], [], []]}
    rcode, *sections = found.get(key) or found.get("*") or [0 if found else 3, [], [["example.com", "SOA", 1200, "ns.example.com admin.example.com 7 3600 600 86400 900"]], []]
    sections = [[[r[0] or name, *r[1:]] for r in s] for s in sections]
    body = b"".join(record(*r, question=name) for s in sections for r in s); counts = [len(s) for s in sections]
    if struct.unpack(">H", query[10:12])[0]: body += b"\0" + struct.pack(">HHIH", 41, 1232, struct.unpack(">I", query[-6:-2])[0] & 0x8000, 0); counts[2] += 1
    if len(body) > 1100 and not tcp: body, counts, flags = b"", [0, 0, 0], 0x8780
    else: flags = 0x8580; note(server, rcode, [name, key], sections, "tcp" if tcp else "udp")
    return query[:2] + struct.pack(">HHHHH", flags | rcode | struct.unpack(">H", query[2:4])[0] & 0x10, 1, *counts) + query[12: at + 4] + body


ready = selectors.DefaultSelector()
for address in sys.argv[3].split(","):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    u = socket.socket(family, socket.SOCK_DGRAM); u.bind((address, 53)); ready.register(u, selectors.EVENT_READ, ("udp", address))
    t = socket.socket(family); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind((address, 53)); t.listen(5); ready.register(t, selectors.EVENT_READ, ("tcp", address))
if len(sys.argv) > 4:  # the neighbour's address, for names without a DNS server
    own = sys.argv[4]
    for group, port in (("224.0.0.251", 5353), ("224.0.0.252", 5355)):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("", port))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton(own)); s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(own)); s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255); s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 255)
        ready.register(s, selectors.EVENT_READ, ("mdns" if port == 5353 else "llmnr", own))
print("ready", flush=True)
while True:
    for key, _ in ready.select():
        how, address = key.data; s = key.fileobj
        try:
            if how == "udp": q, who = s.recvfrom(4096); s.sendto(answer(q, address, False), who)
            elif how == "tcp":
                c, _ = s.accept(); c.settimeout(2)
                while head := c.recv(2):
                    q = c.recv(struct.unpack(">H", head)[0]); out = answer(q, address, True); c.sendall(struct.pack(">H", len(out)) + out)
            elif how == "llmnr":
                q, who = s.recvfrom(4096); name, at = text_name(q, 12)
                if q[2] & 0x80 or name.lower() != "filesrv": continue
                kind = struct.unpack(">H", q[at: at + 2])[0]; rows = [[name, "A", 30, own]] if kind == 1 else []
                note(own, 0, [name, "A" if kind == 1 else str(kind)], [rows, [], []], how); s.sendto(q[:2] + struct.pack(">HHHHH", 0x8000, 1, len(rows), 0, 0) + q[12: at + 4] + b"".join(record(*r) for r in rows), who)
            else:
                q, who = s.recvfrom(4096)
                if who[0] != own: s.sendto(b"\0\0" + struct.pack(">HHHHH", 0x8400, 0, len(zone["*mdns"]), 0, 0) + b"".join(record(*r, flush=0 if r[1] == "PTR" else 0x8000) for r in zone["*mdns"]), ("224.0.0.251", 5353)); note(own, 0, None, [zone["*mdns"], [], []], how)
        except (OSError, ValueError, IndexError, struct.error) as why: print("problem", how, repr(why), flush=True)
