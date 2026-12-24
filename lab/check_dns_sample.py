"""Compares what linux.sddns says about the sample with the DNS server's own log.

    vol -q -s sample/symbols -p plugins -f sample/memory.raw -r csv linux.sddns > report.csv
    python -X utf8 lab/check_sample.py report.csv sample/answers.json
"""
import csv, datetime, json, sys

truth = json.load(open(sys.argv[2], encoding="utf8"))
rows = list(csv.DictReader(line for line in open(sys.argv[1], encoding="utf8", newline="") if line.strip() and not line.startswith("Volatility")))
up, date = (float(line.split()[0]) for line in truth["clock"].splitlines()[:2])  # how long the machine ran, and the date
answers, refused, asked = [], [], set()  # what the server sent, with the time as seconds since 1970
for line in truth["log"]:
    when = date - up + line["t"] / 1e6
    asked.add(tuple(line["question"]))
    for name, kind, ttl, value in line["sections"][0]:
        answers.append((name, kind, value if isinstance(value, str) else " ".join(f'"{text}"' for text in value), when))
    if not line["sections"][0]:
        refused.append((line["question"][0], when))
wrong, late = [], []
for r in rows:
    said = [t for n, k, a, t in answers if (n, k, a) == (r["Name"], r["Type"], r["Answer"])] if r["Result"] == "answer" else [t for n, t in refused if n == r["Name"]]
    if not said:
        wrong.append(r["Name"])
    elif r["Received"] != "-":
        late.append(min(abs(datetime.datetime.fromisoformat(r["Received"].replace(" UTC", "+00:00")).timestamp() - t) for t in said))
shown = {r["Name"] for r in rows}
names = {name for name, _ in truth["asked for"]}
print(f"names that were asked for: {len(names & shown)} of {len(names)}", *sorted(names - shown))
print(f"names that nobody asked for: {len(shown & set(truth['never asked for']))} of {len(truth['never asked for'])}")
print(f"rows: {len(rows)}, not in the server's log: {len(wrong)}", *wrong)
print(f"biggest difference in time: {max(late, default=0):.2f} seconds, in {len(late)} rows with a time")
