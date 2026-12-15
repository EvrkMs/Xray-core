package geodata

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/geodata/strmatcher"
	"google.golang.org/protobuf/proto"
)

func referenceSite(t testing.TB, rule *GeoSiteRule) *strmatcher.MphValueMatcher {
	t.Helper()
	m := strmatcher.NewMphValueMatcher()
	if err := loadSiteMatchers(rule, func(p strmatcher.Matcher) { m.Add(p, 0) }); err != nil {
		t.Fatal(err)
	}
	if err := m.Build(); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestCompactSiteEquivalence(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("xray.location.asset", dir)
	for _, n := range []int{1, 128, 10000} {
		for _, special := range []string{"normal.test", ".leading.test", strings.Repeat("x", 257), ""} {
			site := &GeoSite{Code: "TEST"}
			for i := range n {
				key := "label" + strconv.Itoa(i%113) + ".test"
				site.Domain = append(site.Domain, &Domain{Type: Domain_Domain, Value: key})
				if i%3 == 0 {
					site.Domain = append(site.Domain, &Domain{Type: Domain_Full, Value: key})
				}
			}
			site.Domain = append(site.Domain, &Domain{Type: Domain_Full, Value: special}, &Domain{Type: Domain_Domain, Value: "UPPER.TEST"}, &Domain{Type: Domain_Substr, Value: "matchme"}, &Domain{Type: Domain_Regex, Value: "^regex[0-9]"})
			data, err := proto.Marshal(&GeoSiteList{Entry: []*GeoSite{site}})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "test.dat"), data, 0600); err != nil {
				t.Fatal(err)
			}
			rule := &GeoSiteRule{File: "test.dat", Code: "TEST"}
			ref := referenceSite(t, rule)
			got, err := buildCompactSite(rule)
			if err != nil {
				t.Fatal(err)
			}
			names := []string{special, "sub." + special, "upper.test", "sub.upper.test", "a.matchme", "regex1", "regex", "sub.leading.test", "unknown"}
			for i := range 114 {
				key := "label" + strconv.Itoa(i) + ".test"
				names = append(names, key, "sub."+key)
			}
			for _, q := range names {
				if got.MatchAny(q) != ref.MatchAny(q) || !slices.Equal(got.Match(q), ref.Match(q)) {
					t.Fatalf("n=%d special=%q query=%q: got %v, want %v", n, special, q, got.Match(q), ref.Match(q))
				}
			}
		}
	}
}

// Set GEOSITE_FILE and GEOSITE_CODE to benchmark the same section with both builders.
func BenchmarkCompactSiteBuild(b *testing.B) {
	rule := &GeoSiteRule{File: os.Getenv("GEOSITE_FILE"), Code: os.Getenv("GEOSITE_CODE")}
	if rule.File == "" || rule.Code == "" {
		b.Skip("set GEOSITE_FILE and GEOSITE_CODE")
	}
	b.Run("reference", func(b *testing.B) {
		for b.Loop() {
			runtime.KeepAlive(referenceSite(b, rule))
		}
	})
	b.Run("arena", func(b *testing.B) {
		for b.Loop() {
			m, err := buildCompactSite(rule)
			if err != nil {
				b.Fatal(err)
			}
			runtime.KeepAlive(m)
		}
	})
}

// Run each subtest in a fresh process. Sampling HeapAlloc can miss short spikes.
func TestGeoSitePeak(t *testing.T) {
	rule := &GeoSiteRule{File: os.Getenv("GEOSITE_FILE"), Code: os.Getenv("GEOSITE_CODE")}
	if rule.File == "" || rule.Code == "" {
		t.Skip("set GEOSITE_FILE and GEOSITE_CODE")
	}
	t.Run("reference", func(t *testing.T) {
		runtime.KeepAlive(measureGeoSiteHeap(t, "reference", func() *strmatcher.MphValueMatcher { return referenceSite(t, rule) }))
	})
	t.Run("arena", func(t *testing.T) {
		runtime.KeepAlive(measureGeoSiteHeap(t, "arena", func() *strmatcher.MphValueMatcher {
			m, err := buildCompactSite(rule)
			if err != nil {
				t.Fatal(err)
			}
			return m
		}))
	})
}
func measureGeoSiteHeap(t *testing.T, name string, build func() *strmatcher.MphValueMatcher) *strmatcher.MphValueMatcher {
	runtime.GC()
	var a, c runtime.MemStats
	runtime.ReadMemStats(&a)
	done := make(chan struct{})
	result := make(chan uint64)
	go func() {
		var st runtime.MemStats
		peak := a.HeapAlloc
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			runtime.ReadMemStats(&st)
			peak = max(peak, st.HeapAlloc)
			select {
			case <-done:
				result <- peak
				return
			case <-tick.C:
			}
		}
	}()
	start := time.Now()
	x := build()
	elapsed := time.Since(start)
	close(done)
	peak := <-result
	runtime.GC()
	runtime.ReadMemStats(&c)
	t.Logf("%s build %v peak %.2f retained %.2f MiB", name, elapsed, float64(peak-a.HeapAlloc)/(1<<20), float64(int64(c.HeapAlloc)-int64(a.HeapAlloc))/(1<<20))
	return x
}

func TestSiteCapacity(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("xray.location.asset", dir)
	for _, count := range []int{1, 10000} {
		s := &GeoSite{Code: "TEST"}
		want := 0
		for i := range count {
			name := "abc.test"
			if i >= count/2 {
				name = "a.much.longer.name.example"
			}
			s.Domain = append(s.Domain, &Domain{Type: Domain_Domain, Value: name})
			want += len(name) + 1
		}
		s.Domain = append(s.Domain,
			&Domain{Type: Domain_Full, Value: ".x"},
			&Domain{Type: Domain_Domain, Value: strings.Repeat("x", 255)},
			&Domain{Type: Domain_Full, Value: "K"},
			&Domain{Type: Domain_Substr, Value: "ignore"},
			&Domain{Type: Domain_Regex, Value: "^ignore$"})
		want += 3 + 2 + 258 + 2 // .x, parent x, long record and normalized k
		data, err := proto.Marshal(&GeoSiteList{Entry: []*GeoSite{{Code: "BEFORE"}, s, {Code: "AFTER"}}})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "capacity.dat"), data, 0600); err != nil {
			t.Fatal(err)
		}
		hint, seen := -1, 0
		err = loadSiteSized("capacity.dat", "TEST", "", func(n int) { hint = n }, func(Domain_Type, []byte) { seen++ })
		if err != nil || hint != want || seen != len(s.Domain) {
			t.Fatalf("hint %d, want %d, read %d of %d, err %v", hint, want, seen, len(s.Domain), err)
		}
	}
}
