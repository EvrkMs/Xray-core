# GeoSite comparison

This independent branch benchmarks four immutable Xray commits. Change versions.txt in a reviewed commit and push to ci/geosite-comparison to repeat the run. The workflow lives only on this branch. GitHub's manual dispatch requires the workflow on the default branch.

On Linux with Go 1.27.5, Python 3, curl and writable /proc/self/clear_refs, use a fresh directory for each run.

    export LAB=$(mktemp -d)
    bash setup.sh
    bash compile.sh
    python3 run.py
    python3 report.py

Each row in versions.txt names a build, GitHub owner and full commit. Keep main as the reference. The three older sources select the mobile matcher through a test-only OS selector after native package tests. pr7657 uses its own factory. This Linux experiment does not measure iOS memory limits.

The reference decodes each category once using protobuf. All binaries read the same JSON queries. The sample includes the first 128 entries and every 127th entry below two million, with exact, prefixed, subdomain and invalid suffix variants. The three generated sets have 95,000 entries each and exercise long attributes, duplicate keys and mixed match types. A mismatch in index order or multiplicity fails the final step even if boolean decisions agree.

Each process builds a single matcher. Timed runs rotate implementation order and alternate MatchAny and Match after warmup. Memory runs sample HeapAlloc, reset Linux VmHWM before building, and measure resident pages before and after the query sweep. Heap samples can miss short spikes. Forced scavenging measures reclaimable memory under controlled conditions. Warm RSS includes query processing overhead.

Download the artifact for raw samples, benchstat confidence intervals, example mismatches and separate CPU and memory profiles. Within each dataset/version directory, build, any and match are CPU samples. heap shows retained Go bytes after GC and allocs shows cumulative allocations through construction, including setup. Neither locates the exact peak or counts mmap pages. Each profile has a text summary. For interactive analysis run, for example,

    go tool pprof -http=localhost:8080 ru/pr7657/build.pprof

Only run reviewed commits. The job executes test code from each listed repository with read-only repository permissions.
