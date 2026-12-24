"""Breaks the plugin's output in many small ways and counts how often score_dns2.py notices: python score_can_fail.py run/dns2_d12"""
import contextlib, csv, io, os, random, shutil, sys, tempfile
import score_dns2

folder = sys.argv[1]
shutil.copytree(folder, tmp := os.path.join(tempfile.mkdtemp(), os.path.basename(folder)), ignore=shutil.ignore_patterns("*.qcow2", "*.raw", "seed", "*.console"))
path = os.path.join(tmp, "full.csv"); whole = list(filter(None, csv.reader(open(path, encoding="utf8")))); head, rows = whole[0], whole[1:]; col = head.index
def shift(text, sec): return text if text == "-" else text[:17] + f"{(int(text[17:19]) + sec) % 60:02}" + text[19:]
WAYS = {"row away": lambda rows, i: rows.pop(i), "row twice": lambda rows, i: rows.append(rows[i]), "name": lambda rows, i: rows[i].__setitem__(col("Name"), "x" + rows[i][col("Name")]),
        "answer": lambda rows, i: rows[i].__setitem__(col("Answer"), rows[i][col("Answer")] + "1"), "ttl": lambda rows, i: rows[i].__setitem__(col("TTL"), str(int(rows[i][col("TTL")].replace("-", "0")) + 1)),
        "server": lambda rows, i: rows[i].__setitem__(col("Server"), "192.0.2.54"), "received 5 s later": lambda rows, i: rows[i].__setitem__(col("Received"), shift(rows[i][col("Received")], 5)), "type": lambda rows, i: rows[i].__setitem__(col("Type"), "MB")}
rng = random.Random(1); used = [i for i, r in enumerate(rows) if r[col("Source")] == "cache" and r[col("Received")] != "-" and r[col("Result")] == "answer" and r[col("Type")] != "CAA"]
for way, change in WAYS.items():
    seen = 0
    for _ in range(12):
        broken = [list(r) for r in rows]; change(broken, rng.choice(used))
        with open(path, "w", encoding="utf8", newline="") as f: csv.writer(f).writerows([head, *broken])
        with contextlib.redirect_stdout(io.StringIO()): seen += score_dns2.check(tmp, "full")
    print(f"{way:20} noticed {seen}/12")
shutil.rmtree(os.path.dirname(tmp))
