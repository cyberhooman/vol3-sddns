"""Checks every row of linux.sddns against the DNS server's own log and against systemd's own list of its cache.

    python score_dns2.py [folder ...]      run/dns2_* or ../results/dns2_* when none is given
"""
import csv, datetime, glob, io, json, os, re, sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
# what these records mean, written by hand from RFC 9460. systemd before 256 prints them as numbers
MEANING = {"00010000010006026832026833" "0003000201bb" "00040008c0000215c0000216" "0006001020010db8000000000000000000000021": '1 . alpn="h2,h3" port=443 ipv4hint=192.0.2.21,192.0.2.22 ipv6hint=2001:db8::21',
           "000004706f6f6c076578616d706c6503636f6d00": "0 pool.example.com", "000103646e73076578616d706c6503636f6d000001000403646f74": '1 dns.example.com alpn="dot"'}
quote = lambda t: '"' + "".join(c if " " <= c < "\x7f" and c != '"' else f"\\{ord(c):03}" for c in t) + '"'


def right(kind, value):
    """The text we want to see for one record of the server's log."""
    if kind == "TXT": return " ".join(map(quote, value))
    if kind in ("CAA", "TYPE731") or value in MEANING: return MEANING.get(value, f"\\# {len(value) // 2} {value}")
    return value


def check(folder, image):
    read = lambda ext: open(os.path.join(folder, f"{image}.{ext}"), encoding="utf8").read()
    truth, text = json.loads(read("json")), read("csv")
    up, date = truth["clock"].split("\n")[:2]  # what the machine itself said: how long it runs, and the date
    boot = (float(date) - float(up.split()[0])) * 1e6
    rows = [{k: v.replace("\\\\", "\\") for k, v in r.items()} for r in csv.DictReader(io.StringIO(text))]
    said, asked = [], []  # what the server sent: records and refusals, with the time
    for l in truth["log"]:
        said += [(n.lower(), k, right(k, v), str(ttl), l["server"], l["t"]) for n, k, ttl, v in l["sections"][0]]
        if not l["sections"][0] and l["question"]: asked.append((l["question"][0].lower(), l["question"][1], l["rcode"], l["server"], l["t"]))
    wrong, notes = [], Counter()
    zone = {tuple(m) for m in re.findall(r"^\t(\S+\.(?:arpa|local)) IN (\S+) (\S+)$", "\n".join(re.findall(r"^ZONE:\n((?:\t.*\n)*)", truth["dump"] + truth.get("box", ""), re.M)), re.M)}
    for r in rows:
        when = None if r["Received"] == "-" else (datetime.datetime.fromisoformat(r["Received"].replace(" UTC", "+00:00")).timestamp() * 1e6 - boot)
        near = lambda t: when is None or -0.3e6 < when - t < 1.5e6  # the first scenes asked for the date up to 0.22 s too late
        server = lambda s: r["Server"] in ("-", s)
        if r["Result"] == "answer":
            found = [x for x in said if x[0] == r["Name"].lower() and x[1] == r["Type"] and (x[2] == r["Answer"] or r["Answer"] == "(not decoded)") and x[3] == r["TTL"] and server(x[4]) and near(x[5])]
        else:
            codes = {"no such name": (3,), "no such record": (0,), "server error": (1, 2, 4, 5)}[r["Result"]]
            found = [x for x in asked if x[0] == r["Name"].lower() and r["Type"] in (x[1], "ANY") and x[2] in codes and server(x[3]) and near(x[4])]
        if not found and r["Source"] == "side record" and (r["Name"], r["Type"], r["Answer"]) in zone: notes["its own mDNS name"] += 1  # the lab's server can't have a log of these
        elif not found: wrong.append(r)
        notes[r["Source"]] += 1; notes["no time"] += when is None; notes["no server"] += r["Server"] == "-"; notes["not decoded"] += r["Answer"] == "(not decoded)"
    # systemd's own list: resolvectl show-cache, or on Debian 11 and 12, which don't have it, what systemd writes to its log
    own, take, shown = Counter(), False, re.findall(r"^\S+ IN .*", truth["show"], re.M)
    for line in ["CACHE:", *("\t" + l for l in shown), *re.findall(r"^\t.* -- NODATA$", truth["dump"], re.M)] if shown else truth["dump"].splitlines():  # show-cache leaves these out
        if not line.startswith("\t"): take = line == "CACHE:"; continue
        if take and (m := re.match(r"\t(\S+) IN (\S+) (?:-- (\S+)|(.*))", line)):
            own[(m[1], m[2].replace("TYPE65", "HTTPS"), m[3] or ("(not decoded)" if m[2] == "CAA" else MEANING.get(m[4].split()[-1], m[4].strip())))] += 1
    main = min(int(r["PID"]) for r in rows); names = {"no such name": "NXDOMAIN", "no such record": "NODATA", "server error": "SERVFAIL"}
    ours = Counter((r["Name"], r["Type"], names.get(r["Result"], r["Answer"])) for r in rows if r["Source"] in ("cache", "side record") and int(r["PID"]) == main)
    both = sum((own & ours).values())
    print(f"{os.path.basename(os.path.normpath(folder))[5:]:9} {image:10} cache {both}/{sum(own.values())} as systemd lists it, {sum((ours - own).values())} more | {len(rows)} rows, {len(wrong)} wrong | {dict(notes)}")
    for r in wrong[:12]: print("      WRONG", {k: v[:70] for k, v in r.items() if k not in ("TreeDepth", "PID")})
    for what, x in (("only systemd", own - ours), ("only we", ours - own)):
        for k in list(x)[:6]: print("     ", what, [p[:80] for p in k], x[k])
    return bool(wrong or own - ours or ours - own)


if __name__ == "__main__":
    folders = sys.argv[1:] or sorted(glob.glob(os.path.join(HERE, "run", "dns2_*[!.]", ""))) or sorted(glob.glob(os.path.join(HERE, "..", "results", "dns2_*", "")))
    sys.exit(any([check(f, i) for f in folders for i in ("full", "flushed", "restarted", "boxed") if os.path.exists(os.path.join(f, i + ".csv"))]))
