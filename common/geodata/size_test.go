package geodata

import (
	"bufio"
	"bytes"
	"io"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
)

func TestSiteBufferSize(t *testing.T) {
	site := &GeoSite{Code: "TEST"}
	for range 5000 {
		site.Domain = append(site.Domain, &Domain{Type: Domain_Domain, Value: "Example.COM", Attribute: []*Domain_Attribute{{Key: "unused"}}})
	}
	site.Domain = append(site.Domain,
		&Domain{Type: Domain_Full, Value: ".K"},
		&Domain{Type: Domain_Domain, Value: strings.Repeat("x", 255)},
		&Domain{Type: Domain_Substr, Value: "ignore"},
		&Domain{Type: Domain_Regex, Value: "^ignore$"})
	data, err := proto.Marshal(site)
	if err != nil {
		t.Fatal(err)
	}
	// Two padding bytes, 5000 short keys, .k plus its parent, and a long key.
	want := 2 + 5000*12 + 3 + 2 + 258
	for _, tc := range []struct {
		name         string
		stream       bool
		window, want int
	}{
		{"random", false, 65536, want},
		{"stream", true, 65536, len(data)},
		{"oversized", false, 128, len(data)},
		{"buffered", false, len(data) + 20, len(data)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := bytes.NewReader(append([]byte("prev"), data...))
			var src io.Reader = r
			if tc.stream {
				src = struct{ io.Reader }{r}
			}
			br := bufio.NewReaderSize(src, tc.window)
			if _, err := br.Discard(4); err != nil {
				t.Fatal(err)
			}
			got := siteBufferSize(src, br, len(data))
			if got != tc.want {
				t.Fatalf("got %d, want %d", got, tc.want)
			}
			rest, err := io.ReadAll(br)
			if err != nil || !bytes.Equal(rest, data) {
				t.Fatal("probe moved the section cursor", err)
			}
		})
	}
}

// Check the sizing hint against the real decoder, including repeated fields.
// A malformed record is rejected by the normal loader, not by the size probe.
func FuzzSiteKeyHint(f *testing.F) {
	for _, b := range [][]byte{
		{}, {0x88, 0, 2}, {8, 2, 0x92, 0, 1, 65}, {8, 2}, {8, 3, 18, 0}, {18, 1, 'X', 8, 3},
		{8, 2, 18, 1, 'x', 18, 2, '.', 'a', 26, 3, 10, 1, 'z'},
		{8, 2, 8, 1, 18, 1, 'a'}, {8, 2, 18, 255},
		{8, 2, 18, 1, 'a', 29, 0, 0, 0, 0},
	} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		v, ok := siteKeyHint(b)
		typ, key, err := decodeDomain(b, nil, nil)
		if err != nil || !ok {
			return
		}
		want := typ == Domain_Domain || typ == Domain_Full
		if (v != nil) != want || (want && !bytes.Equal(v, key)) {
			t.Fatalf("hint %q disagrees with type %d and value %q", v, typ, key)
		}
	})
}
