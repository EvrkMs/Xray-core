package strmatcher

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"iter"
	"math"
	"slices"
	"strings"
	"unsafe"
)

// Flags of a level1 slot, stored above the record offset.
const (
	mphDomain  = 1 << 31 // matches the pattern and its subdomains
	mphFull    = 1 << 30 // matches the pattern only
	mphParent  = 1 << 29 // matches subdomains only, from a pattern with a leading dot
	mphOffMask = mphParent - 1
)

// Kinds of an added pattern, indexes of mphKinds.
const (
	mphKindFull = iota
	mphKindParent
	mphKindDomain
)

// mphKinds are the slot flags in the order Match reports their values.
var mphKinds = [...]uint32{mphFull, mphParent, mphDomain}

// mphMultipliers are odd multipliers for the suffix hash. Build moves to the next one if two patterns collide.
var mphMultipliers = [...]uint64{0x9e3779b97f4a7c15, 0xc2b2ae3d27d4eb4f, 0x165667b19e3779f9, 0x27d4eb2f165667c5}

var (
	errMphCollision = errors.New("strmatcher: suffix hash collision in MphMatcherGroup")
	errMphBuilt     = errors.New("strmatcher: MphMatcherGroup is already built")
)

type mphEntry struct {
	off   uint32 // pattern start in buf
	value uint32
	n     uint32 // pattern length
	kind  uint8
}

// MphMatcherGroup is an implementation of MatcherGroup for Full and Domain matchers.
// Each distinct pattern is stored once as a record in arena: its length (255 means a uvarint length follows),
// its bytes and, if the group holds more than one distinct value, its values. A minimal perfect hash table
// built with hash, displace and compress (http://cmph.sourceforge.net/papers/esa09.pdf) maps a pattern to its
// record. Patterns are hashed from the right, so one pass over the input hashes all its parent domains.
type MphMatcherGroup struct {
	arena  string
	level0 []uint16 // bucket -> seed
	level1 []uint32 // slot -> flags | record offset
	fp     []uint8  // slot -> low byte of its pattern's hash, rejects most misses without reading arena
	n0, n1 uint32
	mul    uint64 // multiplier of the suffix hash
	single uint32 // the only value if !multi
	multi  bool

	buf     []byte // build only, patterns in Add order
	entries []mphEntry
}

func NewMphMatcherGroup() *MphMatcherGroup {
	return new(MphMatcherGroup)
}

// AddFullMatcher implements MatcherGroupForFull.
func (g *MphMatcherGroup) AddFullMatcher(matcher FullMatcher, value uint32) {
	g.add(matcher.Pattern(), mphKindFull, value)
}

// AddDomainMatcher implements MatcherGroupForDomain.
func (g *MphMatcherGroup) AddDomainMatcher(matcher DomainMatcher, value uint32) {
	g.add(matcher.Pattern(), mphKindDomain, value)
}

func (g *MphMatcherGroup) add(pattern string, kind uint8, value uint32) {
	if g.arena != "" {
		panic(errMphBuilt)
	}
	pattern = strings.ToLower(pattern)
	off := uint32(len(g.buf))
	g.buf = append(g.buf, pattern...)
	g.entries = append(g.entries, mphEntry{off: off, value: value, n: uint32(len(pattern)), kind: kind})
	if len(pattern) > 0 && pattern[0] == '.' {
		// ".x" has always matched "*.x" as well, so it also gets a parent-only record for "x"
		g.entries = append(g.entries, mphEntry{off: off + 1, value: value, n: uint32(len(pattern) - 1), kind: mphKindParent})
	}
}

func (g *MphMatcherGroup) key(i uint32) []byte {
	e := &g.entries[i]
	return g.buf[e.off : e.off+e.n]
}

// Build builds the hash table. It must be called once, after the last Add.
func (g *MphMatcherGroup) Build() error {
	if g.arena != "" {
		return errMphBuilt
	}
	if uint64(len(g.buf)) > math.MaxUint32 {
		return errors.New("too many rules for MphMatcherGroup")
	}
	recs := g.writeRecords()
	if len(g.arena) > mphOffMask {
		return errors.New("too many rules for MphMatcherGroup")
	}

	g.sizeTables(len(recs))

	_, err := g.place(len(recs), recs, nil)
	return err
}

func (g *MphMatcherGroup) sizeTables(n int) {
	g.n0 = uint32(max(1, n/3))
	g.n1 = uint32(max(1, n+n/99))
}

// writeRecords writes one record per distinct pattern to arena and returns flags | offset of each.
func (g *MphMatcherGroup) writeRecords() []uint32 {
	g.multi = false
	if len(g.entries) > 0 {
		g.single = g.entries[0].value
		for _, e := range g.entries {
			if e.value != g.single {
				g.multi = true
				break
			}
		}
	}
	// Equal patterns become neighbours in Add order, so their values keep their priority
	order := make([]uint32, len(g.entries))
	for i := range order {
		order[i] = uint32(i)
	}
	slices.SortFunc(order, func(a, b uint32) int {
		return cmp.Or(bytes.Compare(g.key(a), g.key(b)), cmp.Compare(a, b))
	})

	size := len(g.buf) + len(g.entries) + 2
	if g.multi {
		size += 3 * len(g.entries)
	}
	arena := make([]byte, 0, size)
	recs := make([]uint32, 0, len(order))
	var vals [len(mphKinds)][]uint32
	for i := 0; i < len(order); {
		k := g.key(order[i])
		for t := range vals {
			vals[t] = vals[t][:0]
		}
		for ; i < len(order) && bytes.Equal(g.key(order[i]), k); i++ {
			e := &g.entries[order[i]]
			if !slices.Contains(vals[e.kind], e.value) {
				vals[e.kind] = append(vals[e.kind], e.value)
			}
		}
		rec := uint32(len(arena))
		if len(k) < 255 {
			arena = append(arena, byte(len(k)))
		} else {
			arena = binary.AppendUvarint(append(arena, 255), uint64(len(k)))
		}
		arena = append(arena, k...)
		for t, v := range vals {
			if len(v) == 0 {
				continue
			}
			rec |= mphKinds[t]
			if g.multi {
				arena = binary.AppendUvarint(arena, uint64(len(v)))
				for _, x := range v {
					arena = binary.AppendUvarint(arena, uint64(x))
				}
			}
		}
		recs = append(recs, rec)
	}
	// Lookups may point one byte past a pattern, and an empty group needs a record at offset 0 for empty slots
	arena = append(arena, 0)
	if len(recs) == 0 {
		arena = append(arena, 0)
	}
	g.buf, g.entries = nil, nil
	if cap(arena)-len(arena) > len(arena)/32 {
		arena = slices.Clone(arena)
	}
	g.setArena(arena)
	return recs
}

// setArena takes ownership of the records. Callers must never modify them afterward.
func (g *MphMatcherGroup) setArena(arena []byte) {
	g.arena = unsafe.String(unsafe.SliceData(arena), len(arena))
}

// place uses cached hashes for the sorted records from writeRecords.
// Compact builders replay the records and only need hashes for one bucket.
func (g *MphMatcherGroup) place(n int, recs []uint32, records iter.Seq[uint32]) ([]uint32, error) {
	var cached []uint64
	if records == nil {
		cached = make([]uint64, n)
	}
	g.level0 = make([]uint16, g.n0)
	g.level1 = make([]uint32, g.n1)
	g.fp = make([]byte, g.n1)
	for attempt, mul := range mphMultipliers {
		if attempt > 0 {
			clear(g.level0)
			clear(g.level1)
			clear(g.fp)
		}
		g.mul = mul
		unique, err := g.placeBuckets(n, recs, records, cached)
		if err != errMphCollision {
			return unique, err
		}
	}
	return nil, errMphCollision
}

func (g *MphMatcherGroup) placeBuckets(n int, recs []uint32, records iter.Seq[uint32], cached []uint64) ([]uint32, error) {
	// Keep short keys on the fast path during all three hash passes.
	shortHash := func(rec uint32) uint64 {
		p := rec & mphOffMask
		if g.arena[p] == 255 {
			return mphMix(mphHash(g.mul, g.recKey(rec)))
		}
		return mphMix(mphHash(g.mul, g.arena[p+1:p+1+uint32(g.arena[p])]))
	}
	// Fill each bucket backwards, turning end offsets into start offsets.
	start := make([]uint32, g.n0+1)
	if cached != nil {
		for i, rec := range recs {
			h := mphMix(mphHash(g.mul, g.recKey(rec)))
			cached[i] = h
			start[g.bucket(h)]++
		}
	} else {
		for rec := range records {
			start[g.bucket(shortHash(rec))]++
		}
	}
	for i := 1; i < len(start); i++ {
		start[i] += start[i-1]
	}
	members := make([]uint32, n)
	if cached != nil {
		for i, h := range cached {
			b := g.bucket(h)
			start[b]--
			members[start[b]] = uint32(i)
		}
	} else {
		for rec := range records {
			b := g.bucket(shortHash(rec))
			start[b]--
			members[start[b]] = rec
		}
	}

	// Bucket widths are usually small. For skewed inputs use the original
	// sorted order instead of scanning the table once per distinct width.
	var longest uint32
	for i := range g.n0 {
		longest = max(longest, start[i+1]-start[i])
	}
	occupied := make([]uint64, (g.n1+63)/64)
	var hashes []uint64
	var slots []uint32
	total := 0
	for b := range mphBuckets(start, longest) {
		group := members[start[b]:start[b+1]]
		if cached == nil && len(group) > 64 {
			// Merge adjacent duplicates before looking for hash collisions.
			slices.SortFunc(group, func(x, y uint32) int { return strings.Compare(g.recKey(x), g.recKey(y)) })
			used := 0
			for _, rec := range group {
				if used > 0 && g.recKey(group[used-1]) == g.recKey(rec) {
					group[used-1] |= rec &^ uint32(mphOffMask)
					continue
				}
				group[used] = rec
				used++
			}
			clear(group[used:])
			group = group[:used]
		}
		if len(group) > len(hashes) {
			hashes = make([]uint64, len(group))
			slots = make([]uint32, len(group))
		}
		if cached != nil {
			for i, index := range group {
				h := cached[index]
				if slices.Contains(hashes[:i], h) {
					return nil, errMphCollision
				}
				hashes[i] = h
				group[i] = recs[index]
			}
		} else {
			unique := 0
			for _, rec := range group {
				h := shortHash(rec)
				if j := slices.Index(hashes[:unique], h); j >= 0 {
					if g.recKey(group[j]) != g.recKey(rec) {
						return nil, errMphCollision
					}
					group[j] |= rec &^ uint32(mphOffMask)
					continue
				}
				hashes[unique] = h
				group[unique] = rec
				unique++
			}
			clear(group[unique:])
			group = group[:unique]
		}
		total += len(group)
		if err := g.placeBucket(b, group, hashes[:len(group)], slots[:len(group)], occupied); err != nil {
			return nil, err
		}
	}
	if n-total > n/64 {
		return slices.DeleteFunc(members, func(rec uint32) bool { return rec == 0 }), nil
	}
	return nil, nil
}

func mphBuckets(start []uint32, longest uint32) iter.Seq[int] {
	return func(yield func(int) bool) {
		n := len(start) - 1
		width := func(i int) uint32 { return start[i+1] - start[i] }
		if longest <= 64 {
			for w := longest; w > 0; w-- {
				for i := range n {
					if width(i) == w && !yield(i) {
						return
					}
				}
			}
			return
		}
		order := make([]uint32, 0, n)
		for i := range n {
			if width(i) > 0 {
				order = append(order, uint32(i))
			}
		}
		slices.SortStableFunc(order, func(i, j uint32) int { return cmp.Compare(width(int(j)), width(int(i))) })
		for _, i := range order {
			if !yield(int(i)) {
				return
			}
		}
	}
}

func (g *MphMatcherGroup) placeBucket(b int, group []uint32, hashes []uint64, slots []uint32, occupied []uint64) error {
search:
	for seed := range math.MaxUint16 + 1 {
		for i, h := range hashes {
			s := g.slot(h, uint16(seed))
			if occupied[s/64]&(1<<(s%64)) != 0 || slices.Contains(slots[:i], s) {
				continue search
			}
			slots[i] = s
		}
		for i, s := range slots {
			occupied[s/64] |= 1 << (s % 64)
			g.level1[s] = group[i]
			g.fp[s] = byte(hashes[i])
		}
		g.level0[b] = uint16(seed)
		return nil
	}
	return errors.New("strmatcher: no seed found for a bucket in MphMatcherGroup")
}

// mphHash is the suffix hash of s, taken from the right: the hash of s[i:] is the state after reading s[i].
func mphHash(mul uint64, s string) uint64 {
	h := uint64(0)
	for i := len(s) - 1; i >= 0; i-- {
		h = h*mul + uint64(s[i])
	}
	return h
}

// mphMix spreads the weak low bits of a suffix hash.
func mphMix(h uint64) uint64 {
	h ^= h >> 32
	h *= 0xd6e8feb86659fd93
	return h ^ h>>32
}

func (g *MphMatcherGroup) bucket(f uint64) uint32 {
	return uint32(((f >> 32) * uint64(g.n0)) >> 32)
}

func (g *MphMatcherGroup) slot(f uint64, seed uint16) uint32 {
	x := ((f ^ uint64(seed)*0x9e3779b97f4a7c15) * 0xc4ceb9fe1a85ec53) >> 32
	return uint32((x * uint64(g.n1)) >> 32)
}

func (g *MphMatcherGroup) uvarint(p uint32) (x, next uint32) {
	for shift := 0; ; shift += 7 {
		c := g.arena[p]
		p++
		x |= uint32(c&0x7f) << shift
		if c < 0x80 {
			return x, p
		}
	}
}

// recSpan returns where the pattern of the record at off starts and how long it is.
func (g *MphMatcherGroup) recSpan(off uint32) (p, n uint32) {
	n, p = uint32(g.arena[off]), off+1
	if n == 255 {
		n, p = g.uvarint(p)
	}
	return p, n
}

func (g *MphMatcherGroup) recKey(rec uint32) string {
	p, n := g.recSpan(rec & mphOffMask)
	return g.arena[p : p+n]
}

// lookup returns the level1 entry of s, or 0 if s is not a pattern. h is the suffix hash of s.
func (g *MphMatcherGroup) lookup(h uint64, s string) uint32 {
	f := mphMix(h)
	// bucket < n0 == len(level0) and slot < n1 == len(level1) == len(fp), skip the bounds checks
	seed := *(*uint16)(unsafe.Add(unsafe.Pointer(unsafe.SliceData(g.level0)), uintptr(g.bucket(f))*2))
	slot := uintptr(g.slot(f, seed))
	if *(*uint8)(unsafe.Add(unsafe.Pointer(unsafe.SliceData(g.fp)), slot)) != uint8(f) {
		return 0
	}
	e := *(*uint32)(unsafe.Add(unsafe.Pointer(unsafe.SliceData(g.level1)), slot*4))
	if len(s) < 255 {
		// A record whose length byte is len(s) has len(s) pattern bytes after it
		p := unsafe.Add(unsafe.Pointer(unsafe.StringData(g.arena)), e&mphOffMask)
		if int(*(*byte)(p)) == len(s) && unsafe.String((*byte)(unsafe.Add(p, 1)), len(s)) == s {
			return e
		}
		return 0
	}
	if g.recKey(e) == s {
		return e
	}
	return 0
}

// appendValues appends the values of record e for the flags in want, in mphKinds order.
func (g *MphMatcherGroup) appendValues(dst []uint32, e, want uint32) []uint32 {
	if !g.multi {
		for _, flag := range mphKinds {
			if e&want&flag != 0 {
				dst = append(dst, g.single)
			}
		}
		return dst
	}
	if e&want == 0 {
		return dst
	}
	p, n := g.recSpan(e & mphOffMask)
	p += n
	for _, flag := range mphKinds {
		if e&flag == 0 {
			continue
		}
		var count, v uint32
		for count, p = g.uvarint(p); count > 0; count-- {
			v, p = g.uvarint(p)
			if want&flag != 0 {
				dst = append(dst, v)
			}
		}
	}
	return dst
}

// Match implements MatcherGroup.Match. Values of an exact match come first (Full, then Domain), then those of
// the parent domains, nearest first.
func (g *MphMatcherGroup) Match(input string) []uint32 {
	var stack [8]uint32
	parents := stack[:0] // TLD side first
	h, mul := uint64(0), g.mul
	for i := len(input) - 1; i >= 0; i-- {
		if input[i] == '.' {
			if e := g.lookup(h, input[i+1:]); e&(mphDomain|mphParent) != 0 {
				parents = append(parents, e)
			}
		}
		h = h*mul + uint64(input[i])
	}
	exact := g.lookup(h, input)
	if exact&(mphFull|mphDomain) == 0 && len(parents) == 0 {
		return nil
	}
	result := g.appendValues(make([]uint32, 0, len(parents)+1), exact, mphFull|mphDomain)
	for k := len(parents) - 1; k >= 0; k-- {
		result = g.appendValues(result, parents[k], mphParent|mphDomain)
	}
	return result
}

// MatchAny implements MatcherGroup.MatchAny.
func (g *MphMatcherGroup) MatchAny(input string) bool {
	h, mul := uint64(0), g.mul
	for i := len(input) - 1; i >= 0; i-- {
		if input[i] == '.' && g.lookup(h, input[i+1:])&(mphDomain|mphParent) != 0 {
			return true
		}
		h = h*mul + uint64(input[i])
	}
	return g.lookup(h, input)&(mphFull|mphDomain) != 0
}

// mphSuffix is the suffix hash of input[off:], a parent domain of the input.
type mphSuffix struct {
	h   uint64
	off int
}

// mphSuffixes appends the suffix hashes of the parent domains of input to dst, TLD side first, and returns them
// with the hash of input itself: what MatchAny computes, computed once for several groups.
func mphSuffixes(dst []mphSuffix, mul uint64, input string) ([]mphSuffix, uint64) {
	h := uint64(0)
	for i := len(input) - 1; i >= 0; i-- {
		if input[i] == '.' {
			dst = append(dst, mphSuffix{h, i + 1})
		}
		h = h*mul + uint64(input[i])
	}
	return dst, h
}

// matchAnyHashed is MatchAny with parents and h from mphSuffixes(_, mul, input).
func (g *MphMatcherGroup) matchAnyHashed(input string, parents []mphSuffix, h, mul uint64) bool {
	if g.mul != mul {
		return g.MatchAny(input) // built with a later multiplier after a collision
	}
	for _, p := range parents {
		if g.lookup(p.h, input[p.off:])&(mphDomain|mphParent) != 0 {
			return true
		}
	}
	return g.lookup(h, input)&(mphFull|mphDomain) != 0
}
