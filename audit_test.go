package geodata

import (
	"encoding/json"
	"fmt"
	"google.golang.org/protobuf/proto"
	"os"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"strconv"
	"strings"
	"testing"
	"time"
)

func mustAudit(e error) {
	if e != nil {
		panic(e)
	}
}
func auditWrite(path string, x any) {
	b, e := json.Marshal(x)
	mustAudit(e)
	mustAudit(os.WriteFile(path, b, 0600))
}
func auditProc(file, key string) float64 {
	b, e := os.ReadFile("/proc/self/" + file)
	mustAudit(e)
	for _, s := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(s, key+":") {
			n, e := strconv.Atoi(strings.Fields(s)[1])
			mustAudit(e)
			return float64(n) / 1024
		}
	}
	panic(key)
}
func auditProfile(name string) func() {
	f, e := os.Create(name + ".pprof")
	mustAudit(e)
	mustAudit(pprof.StartCPUProfile(f))
	return func() { pprof.StopCPUProfile(); mustAudit(f.Close()) }
}
func TestAudit(t *testing.T) {
	mode := os.Getenv("MODE")
	if mode == "" {
		t.Skip()
	}
	scene := os.Getenv("SCENE")
	file, code := scene+".dat", "TEST"
	switch scene {
	case "ads":
		file, code = "loyalsoldier-geosite.dat", "CATEGORY-ADS-ALL"
	case "ru":
		file, code = "runetfreedom-geosite.dat", "RU-BLOCKED-ALL"
	case "zap":
		file, code = "zapret.dat", "ZAPRET"
	default:
		if mode == "prepare" {
			list := &GeoSite{Code: code}
			for i := range 95000 {
				k := i
				if scene == "dup" {
					k %= 64
				}
				d := &Domain{Type: Domain_Domain, Value: "d" + strconv.Itoa(k) + ".test"}
				if i%5 == 1 {
					d.Type = Domain_Full
				}
				if scene == "attrs" {
					d.Attribute = []*Domain_Attribute{{Key: strings.Repeat("x", 115)}}
				}
				if scene == "mixed" {
					if i%250 == 0 {
						d.Type = Domain_Substr
					}
					if i%3000 == 0 {
						d.Type = Domain_Regex
						d.Value = "^z" + strconv.Itoa(i) + "[0-9]"
					}
				}
				list.Domain = append(list.Domain, d)
			}
			data, e := proto.Marshal(&GeoSiteList{Entry: []*GeoSite{list}})
			mustAudit(e)
			mustAudit(os.WriteFile(os.Getenv("XRAY_LOCATION_ASSET")+"/"+file, data, 0600))
		}
	}
	var q []string
	qfile := os.Getenv("LAB") + "/" + scene + ".json"
	if mode == "prepare" {
		data, e := loadFile(file, code)
		mustAudit(e)
		var list GeoSite
		mustAudit(proto.Unmarshal(data, &list))
		for i, d := range list.Domain {
			if i < 128 || (i%127 == 0 && i < 2000000) {
				v := strings.ToLower(d.Value)
				q = append(q, v, "sub."+v, "x"+v, v+".invalid")
			}
		}
		q = append(q, "d100.test", "a.special.test", "ads.example.org", "invalid.test", "z01")
		auditWrite(qfile, q)
		return
	}
	dr := newDomainRegistry()
	rules := []*DomainRule{{Value: &DomainRule_Geosite{Geosite: &GeoSiteRule{File: file, Code: code}}}}
	memory := mode == "memory"
	var before, post runtime.MemStats
	var base, high, cold float64
	var peak uint64
	done := make(chan struct{})
	peaks := make(chan uint64)
	if memory {
		debug.FreeOSMemory()
		base = auditProc("smaps_rollup", "Rss")
		mustAudit(os.WriteFile("/proc/self/clear_refs", []byte("5"), 0600))
		runtime.ReadMemStats(&before)
		go func() {
			ticker := time.NewTicker(time.Millisecond)
			defer ticker.Stop()
			p := before.HeapAlloc
			var sample runtime.MemStats
			for {
				select {
				case <-done:
					peaks <- p
					return
				case <-ticker.C:
					runtime.ReadMemStats(&sample)
					p = max(p, sample.HeapAlloc)
				}
			}
		}()
	}
	var stop func()
	if mode == "profile" {
		stop = auditProfile("build")
	}
	start := time.Now()
	m, e := dr.BuildDomainMatcher(rules)
	ns := time.Since(start).Nanoseconds()
	mustAudit(e)
	if memory {
		runtime.ReadMemStats(&post)
		close(done)
		peak = max(<-peaks, post.HeapAlloc)
		high = auditProc("status", "VmHWM")
		runtime.GC()
		runtime.ReadMemStats(&post)
		debug.FreeOSMemory()
		cold = auditProc("smaps_rollup", "Rss")
	}
	if mode == "profile" {
		stop()
		runtime.GC()
		for _, s := range []string{"heap", "allocs"} {
			f, e := os.Create(s + ".pprof")
			mustAudit(e)
			mustAudit(pprof.Lookup(s).WriteTo(f, 0))
			mustAudit(f.Close())
		}
	}
	b, e := os.ReadFile(qfile)
	mustAudit(e)
	mustAudit(json.Unmarshal(b, &q))
	if mode == "check" {
		out := make([][]uint32, len(q))
		for i, v := range q {
			out[i] = m.Match(v)
			if (len(out[i]) > 0) != m.MatchAny(v) {
				t.Fatal(v)
			}
		}
		auditWrite("ids.json", out)
		return
	}
	sum := 0
	lookup := func(any bool, n int) float64 {
		start := time.Now()
		if any {
			for i := range n {
				if m.MatchAny(q[i%len(q)]) {
					sum++
				}
			}
		} else {
			for i := range n {
				sum += len(m.Match(q[i%len(q)]))
			}
		}
		return float64(time.Since(start).Nanoseconds()) / float64(n)
	}
	lookup(true, len(q))
	lookup(false, len(q))
	if memory {
		debug.FreeOSMemory()
		warm := auditProc("smaps_rollup", "Rss")
		maps, e := os.ReadFile("/proc/self/maps")
		mustAudit(e)
		fmt.Printf("DATA %.4f %.4f %.4f %.4f %.4f %.4f %d\n", float64(peak-before.HeapAlloc)/(1<<20), float64(int64(post.HeapAlloc)-int64(before.HeapAlloc))/(1<<20), base, high, cold-base, warm-base, strings.Count(string(maps), "xray-mmap"))
	} else {
		times := [2]float64{}
		for i := range 2 {
			j := (i + int(os.Getenv("ROUND")[0])) % 2
			if mode == "profile" {
				stop = auditProfile([]string{"any", "match"}[j])
			}
			times[j] = lookup(j == 0, 500000)
			if mode == "profile" {
				stop()
			}
		}
		fmt.Printf("DATA %d %.3f %.3f\n", ns, times[0], times[1])
	}
	runtime.KeepAlive(sum)
	runtime.KeepAlive(m)
}
