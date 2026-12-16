import csv, json, os, platform, subprocess, sys
from pathlib import Path

lab = Path(os.environ["LAB"])
out = lab / "results"
names = [s.split()[0] for s in Path("versions.txt").read_text().splitlines()]
scenes = "ru ads zap attrs dup mixed".split()
os.environ.update(GOMAXPROCS="4", XRAY_LOCATION_ASSET=str(lab/"assets"))
(out/"environment.json").write_text(json.dumps(dict(system=platform.platform(),cpu=next(
    s for s in Path("/proc/cpuinfo").read_text().splitlines() if s.startswith("model name")),
    go=subprocess.check_output(["go","version"],text=True).strip(),gomaxprocs=4),indent=2))

def run(v,c,mode,i=0):
    d = out/c/v
    d.mkdir(exist_ok=True,parents=True)
    env = dict(os.environ,SCENE=c,MODE=mode,ROUND=str(i%2))
    r = subprocess.run([lab/"bin"/v,"-test.run","^TestAudit$"],cwd=d,env=env,
                       stdout=subprocess.PIPE,text=True,timeout=240)
    if r.returncode:
        print(r.stdout)
        r.check_returncode()
    if mode=="check":
        return json.loads((d/"ids.json").read_text())
    if mode=="profile":
        for key in ["heap","allocs","build","any","match"]:
            with (d/(key+".txt")).open("w") as f:
                subprocess.run(["go","tool","pprof","-top","-nodecount=12",lab/"bin"/v,
                                d/(key+".pprof")],stdout=f,check=True)
    return next(s.split()[1:] for s in r.stdout.splitlines() if s.startswith("DATA "))

diffs={}
for c in scenes:
    q=json.loads((lab/(c+".json")).read_text())
    ref=run("main",c,"check")
    assert len(ref)==len(q)
    for v in names[1:]:
        got=run(v,c,"check")
        assert len(got)==len(q)
        delta=[(k,a,b) for k,a,b in zip(q,ref,got) if (a or [])!=(b or [])]
        diffs[c+"/"+v]=dict(total=len(q),ids=len(delta),boolean=sum(
            bool(a)!=bool(b) for k,a,b in delta),examples=delta[:5])
        print(c,v,len(delta),flush=True)
(out/"mismatches.json").write_text(json.dumps(diffs,indent=2))
for mode,n,keys in [("time",12,"build_ns any_ns match_ns"),
                    ("memory",4,"peak live base high cold warm maps")]:
    with (out/(mode+".csv")).open("w",buffering=1) as f:
        writer=csv.writer(f)
        writer.writerow(["scene","version","round"]+keys.split())
        for i in range(n):
            print(mode,i+1,flush=True)
            for c in scenes:
                for j in range(len(names)):
                    v=names[(i+j)%len(names)]
                    data=run(v,c,mode,i)
                    writer.writerow([c,v,i+1]+data)
                    if mode=="time":
                        with (out/(v+".bench")).open("a") as b:
                            for key,value in zip(["Build","MatchAny","Match"],data):
                                print(f"Benchmark{key}/{c} {1 if key=='Build' else 500000} {value} ns/op",file=b)
for c in scenes:
    print("profile",c,flush=True)
    for v in names:
        run(v,c,"profile")
with (out/"benchstat.txt").open("w") as f:
    subprocess.run([Path(subprocess.check_output(["go","env","GOPATH"],text=True).strip())/"bin/benchstat",
                    *[v+".bench" for v in names]],cwd=out,stdout=f,check=True)
