"""Makes the memory sample of linux.sddns: an Ubuntu machine on which a harmless script asks for names the way malware does.

    python make_dns_sample.py        needs dl/ubuntu24/disk.img and its symbol file, writes run/dns_sample/memory.raw and answers.json

The DNS server runs inside the machine, in a network of its own. All names and addresses are the ones that are reserved for examples.
Its log is the list of right answers. Free memory is filled with zeros first, so that the file gets small when it is packed.
"""
import json, os, sys
sys.argv = [sys.argv[0], "ubuntu24"]
import scene_dns2 as s

OUT = s.OUT = os.path.join(s.base.HERE, "run", "dns_sample"); os.makedirs(OUT, exist_ok=True)
A, one = s.A, s.one
# what a normal machine asks for
WORK = {"mirror.example.org": {"A": [0, [[None, "CNAME", 1800, "eu.mirror.example.org"], ["eu.mirror.example.org", "A", 3600, "198.51.100.10"]], [], []]},
        "shop.example.com": A(3600, "198.51.100.20", "198.51.100.21"), "mail.example.com": one("MX", 3600, "10 mx1.example.com"), "time.example.org": A(7200, "198.51.100.30")}
# what the script asks for: a server, a text with orders in it, names made by a formula, stolen data inside a name, and a name with a short life
FORMULA = ["qx7vtkd.example.net", "m2rwz9f.example.net", "hh40cbe.example.net", "zp8ynal.example.net", "u5sjg1o.example.net", "bd3kexw.example.net"]
THEFT = ["01." + "users.csv".encode().hex() + ".data.example.net", "02." + "4 rows sent".encode().hex() + ".data.example.net"]
NO = {"*": [3, [], [["example.net", "SOA", 1200, "ns.example.net admin.example.net 7 3600 600 86400 900"]], []]}  # "no such name", to be kept for 900 seconds
BAD = {**{n: NO for n in FORMULA}, "cdn-status.example.net": A(3600, "203.0.113.77"), "job.cdn-status.example.net": one("TXT", 3600, ["next=300 run=none"]), **{n: A(3600, "203.0.113.1") for n in THEFT}, "ping.example.net": A(15, "203.0.113.78")}
# these stand in a file and nobody asks for them
NEVER = ["login-check.example.net", "free-files.example.net", "update-win.example.net", "secure-pay.example.net", "img-host.example.net"]
ask = lambda names: "".join(f"{how} {n} {k}\n" for how, n, k in names)
WORK_ASK = ask([("libc", "mirror.example.org", "A"), ("libc", "shop.example.com", "A"), ("udp", "mail.example.com", "MX"), ("udp", "time.example.org", "A")])
BAD_ASK = ask([("libc", "cdn-status.example.net", "A"), ("udp", "job.cdn-status.example.net", "TXT"), *(("udp", n, "A") for n in FORMULA), *(("udp", n, "A") for n in THEFT), ("udp", "ping.example.net", "A")])


def main():
    m = s.start(); put, fetch = s.tools(m)
    try:
        kernel, version = m.run("uname -r"), m.run("resolvectl --version | head -1")
        m.run(s.SETUP); server = open(os.path.join(s.base.HERE, "dns2_server.py"), encoding="utf8").read()
        put("/root/dns2_server.py", server); put("/root/dns2_client.py", open(os.path.join(s.base.HERE, "dns2_client.py"), encoding="utf8").read())
        put("/root/dns2_server_wire.py", server[server.index("def wire"): server.index("def rdata")]); put("/root/zone.json", json.dumps({"*bulk": {}, "*mdns": [], **WORK, **BAD}))
        put("/root/work.txt", WORK_ASK); put("/root/bad.txt", BAD_ASK); put("/srv/blocklist.txt", "".join(n + "\n" for n in NEVER))
        m.run("sync; echo 3 > /proc/sys/vm/drop_caches")
        m.run("python3 -c \"import mmap; n = int(int([l for l in open('/proc/meminfo') if l.startswith('MemFree')][0].split()[1]) * 1024 * 0.93); a = mmap.mmap(-1, n); z = bytes(1 << 20); [a.write(z) for _ in range(n >> 20)]\"", 200)
        # the machine's own settings stay as Ubuntu ships them, it only gets a DNS server for its network
        s.say(m.run("(setsid ip netns exec srv python3 /root/dns2_server.py /root/zone.json /root/dns2.jsonl 192.0.2.53 >/root/dns2.out 2>&1 &); resolvectl dns lab0 192.0.2.53; resolvectl domain lab0 '~.'; sleep 3; cat /etc/resolv.conf | grep -v '^#'; resolvectl status --no-pager | grep -vi '^ *$' | head -30", 60))
        m.run("cat /srv/blocklist.txt > /dev/null"); s.say(m.run("cd /root; python3 dns2_client.py work.txt; sleep 6; python3 dns2_client.py bad.txt; rm bad.txt; sleep 25", 120))
        traces = m.run("journalctl --no-pager | grep -c 'example\\.net'; grep -rl 'example\\.net' /var/log 2>/dev/null | wc -l; cat /root/dns2.out")
        m.pause(); m.save_memory(os.path.join(OUT, "memory.raw")); m.go_on()
        truth = {"system": "Ubuntu 24.04", "version": version, "kernel": kernel, "clock": m.run("read u _ < /proc/uptime; echo $u $EPOCHREALTIME | tr ' ' '\\n'"), "lines about these names in the journal and in /var/log": traces.split("\n")[:2],
                 "show": m.run("resolvectl show-cache --no-pager", 60), "asked for": [l.split()[1:] for l in (WORK_ASK + BAD_ASK).splitlines()], "never asked for": NEVER, "log": [json.loads(l) for l in fetch("/root/dns2.jsonl").splitlines()]}
        json.dump(truth, open(os.path.join(OUT, "answers.json"), "w", encoding="utf8", newline="\n"), indent=1, ensure_ascii=False); s.say("saved", len(truth["log"]), "answers, traces", traces)
    finally: m.close(); s.time.sleep(1); os.remove(os.path.join(OUT, "disk.qcow2"))


if __name__ == "__main__":
    main()
