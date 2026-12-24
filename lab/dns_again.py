"""Runs the reading part of linux.sddns again on saved process memory, without an image, and writes the same CSV.

    python dns_again.py run/dns2_d12/full.pkl ...
"""
import csv, datetime, os, pickle, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.join(HERE, "..", "plugins", "linux"))
import sddns


def load(path, version=0):
    for pid, (parts, own, boot, now) in pickle.load(open(path, "rb")).items():
        yield pid, own, sddns.Resolved.fitting(sddns.Memory(parts), own if version == 0 else version, boot, now)


if __name__ == "__main__":
    for path in sys.argv[1:]:
        with open(path[:-4] + ".csv", "w", encoding="utf8", newline="") as f:
            out = csv.writer(f); out.writerow("TreeDepth,PID,Received,Name,Type,Result,Answer,TTL,Runs out,Server,Source,Offset".split(","))
            for pid, version, r in load(path):
                t = time.time(); entries, lost = r.cache(); used = len(entries); entries += sddns.SdDns.new_only(r.packets(), entries)
                when = lambda x: f"{sddns.SdDns._when(r.boot, x):%Y-%m-%d %H:%M:%S.%f} UTC" if x else "-"
                for e in entries: out.writerow([0, pid, when(e.received), e.name.replace("\\", "\\\\"), sddns.TYPES.get(e.kind, f"TYPE{e.kind}"), sddns.RESULTS[e.result], (e.answer or "-").replace("\\", "\\\\"), "-" if e.ttl is None else e.ttl, when(e.until), e.server or "-", e.source, hex(e.address)])
                print(path, pid, version, used, "in use,", lost, "lost,", len(entries) - used, "from packets,", round(time.time() - t, 2), "s")
