"""Takes pages away from saved process memory, as if they were not in the image, and checks that linux.sddns then says less, never something wrong.

    python dns_holes.py run/dns2_d12/full.pkl ...
"""
import random, sys
import dns_again
from dns_again import sddns

SAME = ("address", "name", "kind", "result", "until", "server")
for path in sys.argv[1:]:
    for pid, version, whole in dns_again.load(path):
        right = {e.address: e for e in whole.cache()[0]}
        for share in (0.02, 0.1, 0.3, 0.6):
            wrong = shown = lost = unread = untimed = 0
            for seed in range(5):
                rng, parts = random.Random(seed), []
                for start, data in whole.memory.parts:
                    parts += [(start + i, data[i:i + 4096]) for i in range(0, len(data), 4096) if rng.random() > share]
                joined = []
                for start, data in parts:
                    if joined and joined[-1][0] + len(joined[-1][1]) == start: joined[-1] = (joined[-1][0], joined[-1][1] + data)
                    else: joined.append((start, data))
                r = sddns.Resolved.fitting(sddns.Memory(joined), version, whole.boot, whole.now)
                entries, gone = r.cache(); packets = list(r.packets()); shown += len(entries); lost += gone
                known = {(p.address, p.name, p.kind, p.answer) for p in whole.packets()}
                for e in entries:
                    good = right.get(e.address)
                    if not good or any(getattr(good, f) != getattr(e, f) for f in SAME) or e.answer not in (None, good.answer) or e.received not in (None, good.received) or e.source not in (good.source, "maybe old"): wrong += 1; print("   WRONG", e, good)
                    unread += e.answer is None; untimed += e.received is None and good.received is not None
                wrong += sum((p.address, p.name, p.kind, p.answer) not in known for p in packets)
            print(f"{path[4:]:24} pid {pid} {share:4.0%} of the pages away, 5 tries: {shown}/{5 * len(right)} shown, {lost} said to be missing, {unread} without answer, {untimed} without time, {wrong} wrong")
