package geodata

import (
	"bytes"
	"io"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/xtls/xray-core/common/platform/filesystem"

	"go4.org/netipx"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func FuzzIPFields(f *testing.F) {
	for _, input := range [][]byte{
		nil, {10, 1, 255}, {18, 0}, {18, 4, 16, 24, 16, 8}, {18, 5, 10, 1, 1, 10, 0},
		{18, 8, 10, 4, 192, 168, 0, 0, 16, 16}, {18, 2, 16, 128}, {18, 1, 12},
		{10, 1, 65, 24, 1, 18, 2, 8, 42, 42, 0},
	} {
		f.Add(input)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var ref GeoIP
		want := proto.Unmarshal(b, &ref)
		count := 0
		mismatch := false
		_, got := decodeFields(b, false, ipFields(func(c *CIDR) {
			if count >= len(ref.Cidr) || !bytes.Equal(ref.Cidr[count].Ip, c.Ip) || c.Prefix != ref.Cidr[count].Prefix {
				mismatch = true
			}
			count++
		}))
		if (got == nil) != (want == nil) || got == nil && (mismatch || count != len(ref.Cidr)) {
			t.Fatalf("stream=%v proto=%v CIDRs=%d/%d", got, want, count, len(ref.Cidr))
		}
	})
}

func TestStreamIPAndRepeatedSections(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("xray.location.asset", dir)
	data := &GeoIP{Code: "TEST"}
	for i := range 16000 {
		data.Cidr = append(data.Cidr, &CIDR{Ip: []byte{10, byte(i >> 8), byte(i), 0}, Prefix: 24})
	}
	buf, err := proto.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	// Insert a single unknown large field before the CIDRs.
	large := protowire.AppendBytes(protowire.AppendTag(nil, 27, 2), make([]byte, 97<<10))
	buf = slices.Insert(buf, 6, large...)
	file := filepath.Join(dir, "fixture.dat")
	write := func(b []byte) {
		if e := os.WriteFile(file, oneEntryGeoSiteFile(b), 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(buf)
	n := 0
	if err := loadIP("fixture.dat", "TEST", func(c *CIDR) {
		if n >= len(data.Cidr) || !bytes.Equal(data.Cidr[n].Ip, c.Ip) || c.Prefix != 24 {
			t.Fatalf("CIDR %d", n)
		}
		n++
	}); err != nil || n != len(data.Cidr) {
		t.Fatalf("count=%d error=%v", n, err)
	}
	orig := filesystem.NewFileReader
	t.Cleanup(func() { filesystem.NewFileReader = orig })
	opens := 0
	filesystem.NewFileReader = func(p string) (io.ReadCloser, error) { opens++; return orig(p) }
	factory := newIPSetFactory()
	r := &GeoIPRule{File: "fixture.dat", Code: "TEST"}
	set, err := factory.GetOrCreateFromGeoIPRules([]*GeoIPRule{r, r, r})
	if err != nil {
		t.Fatal(err)
	}
	again, err := factory.GetOrCreateFromGeoIPRules([]*GeoIPRule{r})
	if err != nil || set != again || opens != 1 {
		t.Fatalf("error=%v opens=%d", err, opens)
	}
	write(buf[:len(buf)-1])
	if _, err := newIPSetFactory().GetOrCreateFromGeoIPRules([]*GeoIPRule{r}); err == nil {
		t.Fatal("truncated section accepted")
	}
}

func TestPendingIPSet(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 123))
	for _, width := range []int{32, 128} {
		for _, order := range []string{"empty", "all", "shuffled", "ascending", "descending"} {
			var want netipx.IPSetBuilder
			var got pendingIPSet
			for i := range 8192 {
				if order == "empty" {
					break
				}
				j := i
				switch order {
				case "shuffled":
					j = rng.IntN(65536)
				case "descending":
					j = 8191 - i
				}
				prefix := width - rng.IntN(6)
				if order == "all" {
					prefix = 0
				}
				addr := netip.AddrFrom4([4]byte{192, 0, byte(j >> 8), byte(j)})
				if width == 128 {
					addr = netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 14: byte(j >> 8), 15: byte(j)})
				}
				p := netip.PrefixFrom(addr, prefix)
				want.AddPrefix(p)
				got.add(p)
			}
			a, e := want.IPSet()
			if e != nil {
				t.Fatal(e)
			}
			b, e := got.finish()
			if e != nil {
				t.Fatal(e)
			}
			if !a.Equal(b) {
				t.Fatalf("different ranges for %d %s", width, order)
			}
			expected := 0
			for _, p := range a.Prefixes() {
				expected = max(expected, p.Bits())
			}
			if expected == 0 {
				expected = 0xfe
				if order == "empty" {
					expected = 0xff
				}
			}
			if int(maxPrefixBits(b)) != expected {
				t.Fatalf("wrong heuristic for %d %s", width, order)
			}
		}
	}
}
