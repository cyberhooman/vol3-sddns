"""Runs inside the lab machine: asks systemd-resolved's own listener the way programs do. Lines of "how name type"."""
import socket, struct, sys, time
N = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "DNAME": 39, "SVCB": 64, "HTTPS": 65, "CAA": 257, "TYPE731": 731}
from dns2_server_wire import wire
for line in open(sys.argv[1]):
    how, name, kind = line.split()
    if how == "libc":
        try: r = sorted({a[4][0] for a in socket.getaddrinfo(name, 80, socket.AF_INET if kind == "A" else socket.AF_INET6)})
        except OSError as why: r = why
        print(line.strip(), "->", r); continue
    q = struct.pack(">6H", 77, 0x0110 if how == "cd" else 0x0100, 1, 0, 0, 1 if how in ("do", "cd") else 0) + wire(name) + struct.pack(">HH", N[kind], 1)
    if how in ("do", "cd"): q += b"\0" + struct.pack(">HHIH", 41, 4096, 0x8000, 0)
    try:
        if how == "tcp":
            s = socket.create_connection(("127.0.0.53", 53), 8); s.sendall(struct.pack(">H", len(q)) + q); a = s.recv(65536)[2:]
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(8); s.sendto(q, ("127.0.0.53", 53)); a = s.recv(65536)
        if "bulk" not in name: print(line.strip(), "-> code", a[3] & 15, "answers", struct.unpack(">H", a[6:8])[0], "bytes", len(a))
    except OSError as why: print(line.strip(), "->", why)
