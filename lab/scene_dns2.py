"""Lookups of every kind for linux.sddns, saved as four memory images one after the other: full, flushed, restarted, boxed.

    LAB=12 python scene_dns2.py            Debian 11, 12 or 13
    python scene_dns2.py ubuntu24          needs dl/ubuntu24/disk.img (only read) and its symbol file
For each image it writes run/dns2_<system>/<image>.csv (what the plugin says), .pkl (the memory the plugin read), .json (the
right answers: the DNS server's own log and systemd's own list of its cache). The image itself is deleted. The scene is
harmless: a DNS server inside the machine, names and addresses that are reserved for examples (RFC 2606, 5737, 3849, 2544).
"""
import base64, gzip, json, os, re, subprocess, sys, time
import base

vm, T0 = base.vm, time.time()
say = lambda *a: print(f"[{time.time() - T0:5.0f} s]", *a, flush=True)
OTHER = sys.argv[1] if len(sys.argv) > 1 else ""
IMAGES = sys.argv[2].split(",") if len(sys.argv) > 2 else ["full", "flushed", "restarted", "boxed"]
LABEL = OTHER or "d" + vm.DEBIAN
OUT = os.path.join(base.HERE, "run", "dns2_" + LABEL); os.makedirs(OUT, exist_ok=True)
PORT = 48000 + 10 * (sum(map(ord, LABEL)) % 90)

soa = ["example.com", "SOA", 1200, "ns.example.com admin.example.com 7 3600 600 86400 900"]
A = lambda ttl, *addresses: {"A": [0, [[None, "A", ttl, a] for a in addresses], [], []]}
one = lambda kind, ttl, *values: {kind: [0, [[None, kind, ttl, v] for v in values], [], []]}
LONG = ".".join(["l" * 63, "o" * 63, "n" * 63, "g" * 45, "example.com"])
ZONE = {
    "*bulk": {}, "plain.example.com": {**A(3600, "192.0.2.10"), **one("AAAA", 3600, "2001:db8::10")},
    "week.example.com": A(604800, "192.0.2.11"), "short.example.com": A(3, "192.0.2.12"), "zero.example.com": A(0, "192.0.2.13"), "again.example.com": A(2, "192.0.2.14"),
    # the reply runs out with a record that is not kept: the name server, its address, or an extra address
    "auth.example.com": {"A": [0, [[None, "A", 3600, "192.0.2.15"]], [["example.com", "NS", 300, "ns.example.com"]], [["ns.example.com", "A", 60, "192.0.2.53"]]]},
    "_sip._tcp.example.com": {"SRV": [0, [[None, "SRV", 1800, "10 60 5060 sip.example.com"], [None, "SRV", 1800, "20 0 5061 sip2.example.com"]], [], [["sip.example.com", "A", 45, "192.0.2.16"]]]},
    "chain.example.com": {"*": [0, [[None, "CNAME", 300, "middle.example.net"], ["middle.example.net", "CNAME", 3600, "end.example.org"], ["end.example.org", "A", 70, "198.51.100.20"]], [], []]},
    "pool.example.com": A(900, *[f"203.0.113.{n}" for n in range(1, 41)]), "big.example.com": one("TXT", 900, *[[f"{n:02} " + "x" * 200] for n in range(12)]),
    "example.com": {**one("SOA", 1200, soa[3]), **one("NS", 7000, "ns.example.com", "ns2.example.com"), **one("MX", 3500, "10 mail.example.com", "20 mail2.example.com"), **one("CAA", 3400, "0005" + b"issueca.example.net".hex())},
    "web.example.com": one("HTTPS", 1700, "0001" + "00" + "0001" + "0006" + "026832026833" + "0003" + "0002" + "01bb" + "0004" + "0008" + "c0000215" + "c0000216" + "0006" + "0010" + "20010db8000000000000000000000021"),
    "alias.example.com": one("HTTPS", 1700, "0000" + "04706f6f6c076578616d706c6503636f6d00"), "_dns.example.com": one("SVCB", 1700, "0001" + "03646e73076578616d706c6503636f6d00" + "0001" + "0004" + "03646f74"),
    "odd.example.com": one("TYPE731", 1600, "deadbeef00ff"), "10.2.0.192.in-addr.arpa": one("PTR", 1500, "plain.example.com"),
    "text.example.com": one("TXT", 1400, ["part one", "part \"two\" \\ end"], ["tab\there, \xc3\xbc, \x7f"]), "_dmarc.example.com": one("TXT", 1400, ["v=DMARC1; p=none"]),
    "old.example.com": one("DNAME", 1300, "new.example.net"), "xn--bcher-kva.example": A(1200, "192.0.2.17"), "a\\032b.example.com": A(1200, "192.0.2.18"), "dot\\.in\\.it.example.com": A(1200, "192.0.2.19"),
    "back\\\\slash.example.com": A(1200, "192.0.2.20"), "\\195\\188ber.example.com": A(1200, "192.0.2.21"), LONG: A(1200, "192.0.2.22"), "upper.example.com": A(1200, "192.0.2.23"), "query.example.com": one("CNAME", 1200, "it\\032is.example.net"),
    "fail.example.com": {"*": [2, [], [], []]}, "refused.example.com": {"*": [5, [], [], []]}, "lost.example.com": {"*": [3, [[None, "CNAME", 500, "nowhere.example.net"]], [["example.net", "SOA", 400, "ns.example.net admin.example.net 1 2 3 4 250"]], []]},
    "bare.example.com": {"*": [0, [], [], []]}, "referral.example.com": {"*": [0, [], [["referral.example.com", "NS", 900, "ns.example.net"]], []]},
    "files.corp.example": A(2500, "198.51.100.30"), "wiki.corp.example": A(2600, "198.51.100.31"), "v6.six.example": one("AAAA", 2700, "2001:db8::30"), "v4.six.example": A(2800, "192.0.2.32"),
    "after1.example.com": A(1100, "192.0.2.41"), "after2.example.com": one("TXT", 1100, ["after the flush"]), "new1.example.com": A(1000, "192.0.2.42"), "new2.example.com": A(1000, "192.0.2.43"), "stale.example.com": A(2, "192.0.2.44"),
    "box1.example.com": A(950, "192.0.2.45"), "box2.example.com": one("AAAA", 950, "2001:db8::45"),
    "*mdns": [["printer.local", "A", 120, "198.51.100.77"], ["_ipp._tcp.local", "PTR", 4500, "Front\\032Desk._ipp._tcp.local"], ["Front\\032Desk._ipp._tcp.local", "SRV", 120, "0 0 631 printer.local"], ["Front\\032Desk._ipp._tcp.local", "TXT", 4500, ["txtvers=1", "note=lab"]]],
}
ASK = f"""udp plain.example.com A
udp plain.example.com AAAA
libc week.example.com A
udp short.example.com A
udp zero.example.com A
udp again.example.com A
do auth.example.com A
udp _sip._tcp.example.com SRV
udp chain.example.com A
udp pool.example.com A
tcp big.example.com TXT
udp example.com SOA
udp example.com NS
udp example.com MX
udp example.com CAA
udp web.example.com HTTPS
udp alias.example.com HTTPS
cd _dns.example.com SVCB
udp odd.example.com TYPE731
udp 10.2.0.192.in-addr.arpa PTR
udp text.example.com TXT
udp _dmarc.example.com TXT
udp old.example.com DNAME
libc xn--bcher-kva.example A
udp a\\032b.example.com A
udp dot\\.in\\.it.example.com A
udp back\\\\slash.example.com A
udp \\195\\188ber.example.com A
udp {LONG} A
udp UPPER.Example.COM A
udp query.example.com CNAME
udp fail.example.com A
udp refused.example.com A
udp lost.example.com A
udp bare.example.com A
udp referral.example.com A
udp nodata.example.com A
udp plain.example.com MX
udp gone.example.com A
do gone2.example.com AAAA
udp files.corp.example A
libc wiki.corp.example A
libc v6.six.example AAAA
udp v4.six.example A
udp zero.example.com A
"""
SETUP = """ip netns add srv; ip -n srv link set lo up
link() { ip link add $1 type veth peer name $2 netns srv; ip addr add $3 dev $1 nodad; ip -n srv addr add $4 dev $2 nodad; ip link set $1 up; ip -n srv link set $2 up; }
link lab0 srv0 192.0.2.99/24 192.0.2.53/24; link lab1 srv1 198.51.100.99/24 198.51.100.53/24; link lab2 srv2 2001:db8:1::99/64 2001:db8:1::53/64
ip route add 224.0.0.0/4 dev lab1; ip -n srv route add 224.0.0.0/4 dev srv1"""
USER = """#cloud-config
ssh_genkeytypes: [ed25519]
bootcmd:
  - mkdir -p /etc/systemd/system/serial-getty@ttyS0.service.d
  - printf '[Service]\\nExecStart=\\nExecStart=-/sbin/agetty --autologin root --noclear --keep-baud 115200 ttyS0 dumb\\n' > /etc/systemd/system/serial-getty@ttyS0.service.d/auto.conf
  - systemctl daemon-reload || true
  - systemctl mask --now systemd-networkd-wait-online.service NetworkManager-wait-online.service dnf-makecache.timer snapd.service unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer || true
runcmd:
  - systemctl restart serial-getty@ttyS0
"""
LINKS = "resolvectl dns lab1 198.51.100.53; resolvectl domain lab1 '~corp.example'; resolvectl dns lab2 2001:db8:1::53; resolvectl domain lab2 '~six.example'; resolvectl llmnr lab1 yes; resolvectl mdns lab1 yes"


def start():
    connect = vm.connect
    vm.connect = lambda port, tries=300: (s := connect(port, tries), s.settimeout(180))[0]  # the PC is busy with other machines
    vm.PORT, FIRST = PORT, base.FIRST
    if not OTHER:
        disk = os.path.join(OUT, "disk.qcow2")
        import shutil; shutil.copyfile(os.path.join(FIRST, "lab.qcow2"), disk)
        vm.RUN = FIRST; boot = vm.direct_boot(); vm.RUN = OUT
        m = vm.Machine("dns2", port=PORT, extra=boot + ["-loadvm", "ready"], disk=disk); m.run("bind 'set enable-bracketed-paste off'"); return m
    vm.RUN = OUT; vm.BASE = os.path.join(vm.ROOT, "dl", OTHER, "disk.img")  # only read: all writes go to our own disk.qcow2
    seed = os.path.join(OUT, "seed"); os.makedirs(seed, exist_ok=True)
    open(os.path.join(seed, "user-data"), "w", newline="\n").write(USER); open(os.path.join(seed, "meta-data"), "w", newline="\n").write(f"instance-id: dns2-{OTHER}\nlocal-hostname: lab\n")
    disk = os.path.join(OUT, "disk.qcow2")
    if os.path.exists(disk): os.remove(disk)
    m = vm.Machine("dns2", port=PORT, extra=["-drive", "file.driver=vvfat,file.dir=" + seed.replace("\\", "/") + ",file.label=CIDATA,if=virtio,format=raw,readonly=on"], disk=disk)
    try: log_in(m); return m
    except BaseException: m.close(); raise


def log_in(m):
    try: m.until(rb"login: |Welcome to", 80)  # typing earlier can stop in the boot menu
    except TimeoutError: pass
    end = time.time() + 540
    while time.time() < end:
        m.serial.sendall(b"\n"); time.sleep(4); m.serial.sendall(b"echo RE''ADY $(id -u) $(cloud-init status | head -1)\n")  # done: cloud-init has restarted this console
        try: m.until(rb"READY 0 status: done", 40); break
        except TimeoutError: pass
    m.text = b""; m.run("stty -echo cols 400; PS1=; export PAGER=cat; dmesg -n 1; bind 'set enable-bracketed-paste off' 2>/dev/null; unset PROMPT_COMMAND; echo 0 > /proc/sys/kernel/watchdog; systemctl stop NetworkManager 2>/dev/null; true", 300)
    say(m.run("systemctl is-system-running --wait 2>&1 | tail -1; . /etc/os-release; echo $PRETTY_NAME; uname -r; command -v python3 ip resolvectl", 500).replace("\n", " | "))


def tools(m):
    """To write a text file in the machine, and to read one."""
    def put(path, text):
        data = base64.b64encode(gzip.compress(text.encode())).decode(); m.run(f": > /root/part")
        for i in range(0, len(data), 3000): m.run(f"printf %s {data[i: i + 3000]} >> /root/part")
        m.run(f"mkdir -p {os.path.dirname(path)}; base64 -d /root/part | gunzip > {path}")
    def fetch(path):
        for left in (2, 1, 0):  # now and then a line of the system gets mixed in
            try: return gzip.decompress(base64.b64decode(m.run(f"gzip -c {path} | base64 -w 200", 200))).decode("utf8", "replace")
            except (ValueError, OSError, EOFError):
                if not left: raise
    return put, fetch


def main():
    m = start(); put, fetch = tools(m)
    symbols = os.path.join(vm.ROOT, "symbols")

    def vol(raw, *rest):
        r = subprocess.run(["vol", "-q", "-s", symbols, "-p", os.path.join(vm.ROOT, "plugins") + ";" + os.path.join(base.HERE, "dnsplug"), "-r", "csv", "-f", raw, *rest], capture_output=True, text=True, encoding="utf8", env={**os.environ, "PYTHONUTF8": "1"})
        if r.returncode or "rror" in r.stderr or "arning" in r.stderr: say(r.stderr[-400:])
        return r.stdout.lstrip()

    def save(name, box=""):
        """Right answers first, then the image, then what the plugin makes of it."""
        truth = {"system": LABEL, "version": version, "kernel": kernel, "clock": m.run("read u _ < /proc/uptime; echo $u $EPOCHREALTIME | tr ' ' '\\n'; pidof systemd-resolved")}
        m.run("journalctl --rotate; journalctl --vacuum-time=1s; true", 60); m.run("systemctl kill -s USR1 systemd-resolved; sleep 3", 60)
        m.run("journalctl -u systemd-resolved -o cat --no-pager > /root/dump.txt; resolvectl show-cache --no-pager > /root/show.txt 2>&1; true", 60)
        truth["dump"] = fetch("/root/dump.txt"); truth["show"] = fetch("/root/show.txt"); truth["box"] = m.run("pkill -USR1 -x systemd-resolve; sleep 2", 60) and "" or (fetch("/root/box.out") if name == "boxed" else ""); truth["log"] = [json.loads(l) for l in fetch("/root/dns2.jsonl").splitlines()]
        m.pause(); raw = os.path.join(OUT, name + ".raw"); m.save_memory(raw)
        json.dump(truth, open(os.path.join(OUT, name + ".json"), "w", encoding="utf8"), indent=0)
        say(name, "saved:", vol(raw, "linux.savedns", "--save", os.path.join(OUT, name + ".pkl")).replace("\n", " | "))
        open(os.path.join(OUT, name + ".csv"), "w", encoding="utf8").write(vol(raw, "linux.sddns", "--carve"))
        if name != os.environ.get("KEEP"): os.remove(raw)
        m.go_on(); say(name, "read by the plugin")

    try:
        kernel = m.run("uname -r"); version = m.run("resolvectl --version | head -1"); say(kernel, version)
        put("/root/net.sh", SETUP + "\n"); say("network:", m.run("sh /root/net.sh 2>&1; ip -br a | grep lab; ip netns", 60))
        server = open(os.path.join(base.HERE, "dns2_server.py"), encoding="utf8").read()
        put("/root/dns2_server.py", server); put("/root/dns2_client.py", open(os.path.join(base.HERE, "dns2_client.py"), encoding="utf8").read())
        put("/root/dns2_server_wire.py", server[server.index("def wire"): server.index("def rdata")]); put("/root/zone.json", json.dumps(ZONE)); put("/root/ask.txt", ASK)
        put("/root/bulk.txt", "".join(f"udp h{n:03}.bulk.example.com A\n" for n in range(600)))
        put("/etc/systemd/resolved.conf.d/lab.conf", "[Resolve]\nDNS=192.0.2.53\nDomains=~.\nDNSSEC=no\nDNSOverTLS=no\nLLMNR=yes\nMulticastDNS=yes\nCache=yes\nDNSStubListener=yes\n")
        put("/etc/systemd/journald.conf.d/lab.conf", "[Journal]\nRateLimitIntervalSec=0\nRateLimitBurst=0\n")
        say(m.run("systemctl restart systemd-journald; (setsid ip netns exec srv python3 /root/dns2_server.py /root/zone.json /root/dns2.jsonl 192.0.2.53,198.51.100.53,2001:db8:1::53 198.51.100.53 >/root/dns2.out 2>&1 &); systemctl enable systemd-resolved 2>/dev/null; systemctl restart systemd-resolved; sleep 2; cat /root/dns2.out; cat /etc/nsswitch.conf | grep hosts; cat /etc/resolv.conf | grep -v '^#'", 120))
        m.run("cp /etc/resolv.conf /root/resolv.old; rm -f /etc/resolv.conf; echo nameserver 127.0.0.53 > /etc/resolv.conf")
        say(m.run(LINKS + "; resolvectl status --no-pager | grep -vi '^ *$' | head -60", 60))
        say(m.run("cd /root; python3 dns2_client.py ask.txt 2>&1", 300)); say(m.run("sleep 3; echo udp again.example.com A > /root/x; python3 dns2_client.py x; resolvectl query --legend=no filesrv 2>&1; resolvectl query --legend=no printer.local 2>&1; resolvectl query --legend=no 'bücher.example' 2>&1; resolvectl query --legend=no --type=TXT text.example.com 2>&1; ip netns exec srv python3 -c \"import socket\" ; sleep 2", 100))
        say(m.run("time python3 dns2_client.py bulk.txt | tail -3; grep -c problem /root/dns2.out; tail -3 /root/dns2.out", 600))
        if "full" in IMAGES: save("full")
        m.run("resolvectl flush-caches; sleep 1; printf 'udp after1.example.com A\\nudp after2.example.com TXT\\n' > /root/x; python3 dns2_client.py x; sleep 1", 60)
        if "flushed" in IMAGES: save("flushed")
        m.run("printf '[Resolve]\\nStaleRetentionSec=1h\\n' > /etc/systemd/resolved.conf.d/stale.conf; systemctl restart systemd-resolved; sleep 2; " + LINKS + "; printf 'udp new1.example.com A\\nudp new2.example.com A\\nudp stale.example.com A\\n' > /root/x; python3 dns2_client.py x; sleep 5; printf 'udp new1.example.com A\\n' > /root/x; python3 dns2_client.py x", 90)
        if "restarted" in IMAGES: save("restarted")
        box = """ip netns add box; ip -n box link set lo up; ip link add box0 netns box type veth peer name srv3 netns srv; ip -n box addr add 203.0.113.99/24 dev box0; ip -n srv addr add 203.0.113.53/24 dev srv3; ip -n box link set box0 up; ip -n srv link set srv3 up
(setsid ip netns exec srv python3 /root/dns2_server.py /root/zone.json /root/dns2.jsonl 203.0.113.53 >/root/dns3.out 2>&1 &)
mkdir -p /root/boxconf; sed s/192.0.2.53/203.0.113.53/ /etc/systemd/resolved.conf.d/lab.conf > /root/boxconf/lab.conf
r=$(ls /usr/lib/systemd/systemd-resolved /lib/systemd/systemd-resolved 2>/dev/null | head -1)
(setsid ip netns exec box unshare -m sh -c "mount -t tmpfs tmpfs /run; mkdir -p /run/systemd/resolve; chown systemd-resolve: /run/systemd/resolve; mount --bind /root/boxconf /etc/systemd/resolved.conf.d; exec $r" > /root/box.out 2>&1 &)
sleep 5; printf 'udp box1.example.com A\\nudp box2.example.com AAAA\\nudp nobox.example.com A\\n' > /root/x; ip netns exec box python3 /root/dns2_client.py /root/x; pidof systemd-resolved; cat /root/box.out | tail -5; cat /root/dns3.out"""
        if "boxed" in IMAGES: put("/root/box.sh", box); say(m.run("sh /root/box.sh 2>&1", 90)); save("boxed")
    finally:
        m.close(); time.sleep(1); os.remove(os.path.join(OUT, "disk.qcow2"))


if __name__ == "__main__":
    main()
