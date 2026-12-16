import csv, json, os, sys
from pathlib import Path
from statistics import median

d = Path(os.environ["LAB"])/"results"
errors = json.loads((d/"mismatches.json").read_text())
names = [s.split()[0] for s in Path("versions.txt").read_text().splitlines()]
rows = {k:list(csv.DictReader((d/(k+".csv")).open())) for k in ("time","memory")}
lines = ["# GeoSite comparison", "", "Medians of 12 timing runs and 4 memory runs on one Linux host.",
         "Heap peak is sampled at 1 ms. Peak RSS covers the process. Cold and warm RSS are changes from baseline after forced scavenging, before and after lookup.",
         "See benchstat.txt for uncertainty and comparisons against main.", ""]
failed = False
for c in "ru ads zap attrs dup mixed".split():
    lines += ["## "+c,"","|Version|Build ms|Any ns|Match ns|Heap peak MiB|Live heap MiB|Peak RSS MiB|Cold Δ MiB|Warm Δ MiB|mmap runs|ID diffs|Boolean diffs|",
              "|---|"+"---:|"*11]
    for v in names:
        subset = {k:[r for r in data if r["scene"]==c and r["version"]==v] for k,data in rows.items()}
        assert len(subset["time"])==12 and len(subset["memory"])==4
        def med(key):
            return median(float(r[key]) for r in subset["time" if key.endswith("_ns") else "memory"])
        diff = errors.get(c+"/"+v,dict(ids=0,boolean=0))
        failed |= bool(diff["ids"] or diff["boolean"])
        maps = sum(int(r["maps"])>0 for r in subset["memory"])
        values = [f"{med('build_ns')/1e6:.1f}",f"{med('any_ns'):.1f}",f"{med('match_ns'):.1f}"]
        values += [f"{med(k):.3f}" for k in "peak live high cold warm".split()]
        lines.append("|"+"|".join([v,*values,str(maps),str(diff["ids"]),str(diff["boolean"])])+"|")
    lines.append("")
lines += ["## Profile highlights","","Top flat consumers for ru-blocked-all. Heap profiles exclude file mappings. CPU samples from short runs may be sparse.",""]
for v in names:
    lines += ["### "+v,"","~~~"]
    for key in ["allocs","heap","build","any","match"]:
        text = (d/"ru"/v/(key+".txt")).read_text().splitlines()
        idx = next((i for i,s in enumerate(text) if "flat%" in s),len(text))
        lines += [key]+(text[idx:idx+4] or ["No samples"])
    lines += ["~~~",""]
lines.append("Index lists differ from main. See mismatches.json." if failed else "All sampled results match main.")
report = "\n".join(lines)+"\n"
(d/"report.md").write_text(report)
print(report)
if os.getenv("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"],"a") as f:
        f.write(report)
if failed:
    sys.exit(2)
