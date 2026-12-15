package strmatcher

import (
	"slices"
	"strings"
	"testing"
)

func TestCompactBuilderCase(t *testing.T) {
	b := NewCompactMphBuilder(32)
	ref := NewMphValueMatcher()
	for _, m := range []Matcher{FullMatcher("EXAMPLE.COM"), DomainMatcher("Example.ORG")} {
		b.Add(m)
		ref.Add(m, 0)
	}
	if err := ref.Build(); err != nil {
		t.Fatal(err)
	}
	got, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"example.com", "sub.example.org"} {
		if ref.MatchAny(s) != got.MatchAny(s) {
			t.Errorf("%s reference=%v compact=%v", s, ref.MatchAny(s), got.MatchAny(s))
		}
	}
}

func TestCompactBuilderRetry(t *testing.T) {
	saved := mphMultipliers
	defer func() { mphMultipliers = saved }()
	mphMultipliers[0] = 1
	b := NewCompactMphBuilder(128)
	b.Add(FullMatcher("ab.com"))
	b.Add(DomainMatcher("ba.com"))
	m, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if m.mph.mul != saved[1] || !m.MatchAny("ab.com") || m.MatchAny("x.ab.com") || !m.MatchAny("x.ba.com") {
		t.Fatal("failed to retry collision")
	}
}

func TestCompactBuilderDuplicateBucket(t *testing.T) {
	b := NewCompactMphBuilder(0)
	for range 1024 {
		b.Add(FullMatcher("exact.test"))
		b.Add(DomainMatcher("both.test"))
		b.Add(FullMatcher("both.test"))
	}
	m, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]bool{"exact.test": true, "x.exact.test": false, "both.test": true, "x.both.test": true, "test": false} {
		if m.MatchAny(q) != want || (len(m.Match(q)) > 0) != want {
			t.Errorf("unexpected result for %q", q)
		}
	}
}

// A compact category assigns zero to every pattern. Changing insertion
// order must preserve both the number of matches and their values.
func TestCompactBuilderInputOrder(t *testing.T) {
	rules := []Matcher{
		FullMatcher("ads.example.com"), DomainMatcher("example.com"),
		FullMatcher("EXACT.TEST"), DomainMatcher("ads.example.com"),
		FullMatcher("exact.test"), DomainMatcher("example.com"),
	}
	ref := NewMphValueMatcher()
	for _, m := range rules {
		ref.Add(m, 0)
	}
	if err := ref.Build(); err != nil {
		t.Fatal(err)
	}
	for _, order := range [][]int{{0, 3, 1, 5, 2, 4}, {4, 2, 5, 1, 3, 0}, {1, 4, 0, 2, 5, 3}} {
		b := NewCompactMphBuilder(0)
		for _, i := range order {
			b.Add(rules[i])
		}
		got, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{"example.com", "ads.example.com", "sub.ads.example.com", "exact.test", "sub.exact.test", "badexample.com", "com"} {
			if have, want := got.Match(q), ref.Match(q); !slices.Equal(have, want) || got.MatchAny(q) != ref.MatchAny(q) {
				t.Fatalf("order %v, query %q: Match %v vs %v, MatchAny %t vs %t", order, q, have, want, got.MatchAny(q), ref.MatchAny(q))
			}
		}
	}
}

func FuzzCompactKeys(f *testing.F) {
	f.Add("x.example", ".Example", uint8(12))
	f.Add("", ".", uint8(3))
	f.Add(strings.Repeat("X", 254), strings.Repeat("Z", 255), uint8(83))
	f.Add("..test", ".test", uint8(150))
	f.Add("ПРИМЕР.РФ", ".пример.рф", uint8(70))
	f.Fuzz(func(t *testing.T, x, y string, times uint8) {
		if len(x)+len(y) > 4096 {
			t.Skip()
		}
		b := NewCompactMphBuilder(0)
		ref := NewMphMatcherGroup()
		for i := range 1 + int(times) {
			k := x
			if i%3 == 0 {
				k = y
			}
			if i%2 == 0 {
				ref.AddDomainMatcher(DomainMatcher(k), 0)
			} else {
				ref.AddFullMatcher(FullMatcher(k), 0)
			}
			b.Key([]byte(k), i%2 == 1)
		}
		if b.fallback != nil {
			t.Fatal("unexpected fallback")
		}
		err := ref.Build()
		m, e := b.Finish()
		if (err == nil) != (e == nil) {
			t.Fatalf("reference %v compact %v", err, e)
		}
		if err != nil {
			return
		}
		for _, k := range []string{x, y, strings.TrimPrefix(x, "."), strings.TrimPrefix(y, "."), "missing.test", ""} {
			for _, s := range []string{strings.ToLower(k), "sub." + strings.ToLower(k), k} {
				if !slices.Equal(ref.Match(s), m.Match(s)) || ref.MatchAny(s) != m.MatchAny(s) {
					t.Fatalf("query %q: %v vs %v", s, ref.Match(s), m.Match(s))
				}
			}
		}
	})
}
