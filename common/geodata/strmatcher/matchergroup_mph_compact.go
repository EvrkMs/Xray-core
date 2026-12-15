package strmatcher

import (
	"bytes"
	"errors"
	"slices"
	"unsafe"
)

// CompactMphBuilder builds a single-value matcher. Keys are copied before the decoder reuses its buffer.
type CompactMphBuilder struct {
	data     []byte
	full     []byte
	both     []byte
	count    int
	out      *MphValueMatcher
	fallback *MphMatcherGroup
	reserve  int
}

func NewCompactMphBuilder(size int) *CompactMphBuilder {
	return &CompactMphBuilder{out: NewMphValueMatcher(), reserve: min(size, 64<<20)}
}

// Add handles patterns that need the regular matcher implementations.
func (b *CompactMphBuilder) Add(m Matcher) {
	switch v := m.(type) {
	case FullMatcher:
		b.Key([]byte(v), true)
	case DomainMatcher:
		b.Key([]byte(v), false)
	default:
		b.out.Add(m, 0)
	}
}

func (b *CompactMphBuilder) addStock(k []byte, full bool) {
	if full {
		b.fallback.AddFullMatcher(FullMatcher(k), 0)
	} else {
		b.fallback.AddDomainMatcher(DomainMatcher(k), 0)
	}
}

func (b *CompactMphBuilder) convert() {
	b.fallback = NewMphMatcherGroup()
	for i, p := 0, 0; p < len(b.data); i++ {
		n := int(b.data[p])
		b.addStock(b.data[p+1:p+1+n], b.isFull(i))
		p += 1 + n
	}
	b.data = nil
	b.full = nil
}

func (b *CompactMphBuilder) isFull(i int) bool { return i/8 < len(b.full) && b.full[i/8]&(1<<(i%8)) != 0 }

// Key adds a lowercase full or suffix pattern with value zero.
func (b *CompactMphBuilder) Key(k []byte, full bool) {
	if b.fallback == nil && (len(k) == 0 || len(k) > 254 || k[0] == '.' || len(b.data)+len(k)+3 >= mphOffMask) {
		b.convert()
	}
	if b.fallback != nil {
		b.addStock(k, full)
		return
	}
	if b.data == nil {
		b.data = make([]byte, 0, b.reserve+8)
	}
	if full {
		if need := b.count/8 + 1 - len(b.full); need > 0 {
			b.full = append(b.full, make([]byte, need)...)
		}
		b.full[b.count/8] |= 1 << (b.count % 8)
	}
	b.count++
	b.data = append(b.data, byte(len(k)))
	b.data = append(b.data, k...)
}

// Finish transfers ownership of the record storage to the matcher.
func (b *CompactMphBuilder) Finish() (*MphValueMatcher, error) {
	defer func() { *b = CompactMphBuilder{} }()
	if b.count > 0 && b.fallback == nil {
		g, err := b.placeArena()
		if err != nil {
			b.convert()
		} else {
			b.out.mph = g
		}
	}
	if b.fallback != nil {
		b.out.mph = b.fallback
		return b.out, b.out.Build()
	}
	if b.out.ac != nil {
		if err := b.out.ac.Build(); err != nil {
			return nil, err
		}
	}
	return b.out, nil
}

func (b *CompactMphBuilder) placeArena() (*MphMatcherGroup, error) {
	n := b.count
	g := &MphMatcherGroup{mul: mphMultipliers[0], n0: uint32(max(1, n/3)), n1: uint32(max(1, n+n/99))}
	// Count records per bucket, then fill each range backwards so ends
	// becomes the array of bucket starts. Offsets carry the match flags.
	ends := make([]uint32, g.n0+1)
	for p := 0; p < len(b.data); {
		end := p + 1 + int(b.data[p])
		ends[g.bucket(mphMix(mphHash(g.mul, string(b.data[p+1:end]))))]++
		p = end
	}
	for i := 1; i < len(ends); i++ {
		ends[i] += ends[i-1]
	}
	offsets := make([]uint32, n)
	for i, p := 0, 0; p < len(b.data); i++ {
		end := p + 1 + int(b.data[p])
		bucket := g.bucket(mphMix(mphHash(g.mul, string(b.data[p+1:end]))))
		ends[bucket]--
		flag := uint32(mphDomain)
		if b.isFull(i) {
			flag = mphFull
		}
		if len(b.both) > 0 && b.both[i/8]&(1<<(i%8)) != 0 {
			flag = mphFull | mphDomain
		}
		offsets[ends[bucket]] = uint32(p) | flag
		p = end
	}
	var longest uint32
	for i := range g.n0 {
		longest = max(longest, ends[i+1]-ends[i])
	}
	dropped := 0
	// Bound the per-bucket seed search on duplicate-heavy inputs.
	if longest > 64 {
		// Compare only within each hash bucket. Rebuild dense records when duplicates are significant.
		key := func(v uint32) []byte { p := v & mphOffMask; return b.data[p+1 : p+1+uint32(b.data[p])] }

		for i := range g.n0 {
			a := offsets[ends[i]:ends[i+1]]
			if len(a) < 2 {
				continue
			}
			if len(a) > 12 {
				slices.SortFunc(a, func(x, y uint32) int { return bytes.Compare(key(x), key(y)) })
			}
			used := 0
		next:
			for _, v := range a {
				start := 0
				if len(a) > 12 {
					start = max(0, used-1)
				}
				for j := start; j < used; j++ {
					if bytes.Equal(key(v), key(a[j])) {
						a[j] |= v &^ uint32(mphOffMask)
						dropped++
						continue next
					}
				}
				a[used] = v
				used++
			}
			clear(a[used:])
		}
		return b.compact(offsets, dropped)
	}

	// Use the unused tail of the decoded byte buffer for the slot and seed arrays.
	arena := append(b.data, 0, 0)
	aligned := (len(arena) + 3) &^ 3
	end64 := int64(aligned) + int64(g.n1)*4 + int64(g.n0)*2
	if end64 > int64(^uint(0)>>1) {
		return nil, errors.New("compact MPH tables exceed addressable memory")
	}
	end := int(end64)
	if cap(arena) < end || cap(arena)-end > end/32 {
		exact := make([]byte, end)
		copy(exact, arena)
		arena = exact[:len(arena)]
	}
	// The byte slice starts at an allocator-aligned address. Both tables
	// contain only integers and lie beyond the immutable string prefix.
	tail := arena[aligned:end]
	clear(tail)
	g.level1 = unsafe.Slice((*uint32)(unsafe.Pointer(&tail[0])), int(g.n1))
	g.level0 = unsafe.Slice((*uint16)(unsafe.Pointer(&tail[int(g.n1)*4])), int(g.n0))
	g.fp = make([]byte, g.n1)
	g.arena = unsafe.String(unsafe.SliceData(arena), len(arena))
	occupied := make([]uint64, (g.n1+63)/64)
	hashes := make([]uint64, longest)
	slots := make([]uint32, longest)
	for width := longest; width > 0; width-- {
		for b := range g.n0 {
			if ends[b+1]-ends[b] != width {
				continue
			}
			group := offsets[ends[b]:ends[b+1]]
			unique := 0
			for _, p := range group {
				key := g.recKey(p & mphOffMask)
				h := mphMix(mphHash(g.mul, key))
				if j := slices.Index(hashes[:unique], h); j >= 0 {
					if g.recKey(group[j]) != key {
						return nil, errMphCollision
					}
					group[j] |= p &^ uint32(mphOffMask)
					continue
				}
				hashes[unique] = h
				group[unique] = p
				unique++
			}

			dropped += len(group) - unique
			clear(group[unique:])
			group = group[:unique]
		seedLoop:
			for seed := 0; ; seed++ {
				if seed > 65535 {
					return nil, errors.New("seed overflow")
				}
				for i := range group {
					s := g.slot(hashes[i], uint16(seed))
					if occupied[s>>6]&(1<<(s&63)) != 0 || slices.Contains(slots[:i], s) {
						continue seedLoop
					}
					slots[i] = s
				}
				for i, p := range group {
					s := slots[i]
					occupied[s>>6] |= 1 << (s & 63)
					g.level1[s] = p
					g.fp[s] = byte(hashes[i])
				}
				g.level0[b] = uint16(seed)
				break
			}
		}
	}
	// Repack when duplicates account for more than 1/64 of the records.
	if dropped > n/64 {
		return b.compact(offsets, dropped)
	}
	return g, nil
}

func (b *CompactMphBuilder) compact(offsets []uint32, dropped int) (*MphMatcherGroup, error) {
	key := func(v uint32) []byte { p := v & mphOffMask; return b.data[p+1 : p+1+uint32(b.data[p])] }
	if dropped == 0 {
		return nil, errors.New("skewed buckets")
	}

	unique := len(offsets) - dropped
	out := NewCompactMphBuilder(0)
	size := 0
	for _, v := range offsets {
		if v != 0 {
			size += 1 + len(key(v))
		}
	}
	out.reserve = size + 4*(unique+unique/99) + 2*max(1, unique/3)
	out.both = make([]byte, (unique+7)/8)
	for _, v := range offsets {
		if v != 0 {
			if v&(mphDomain|mphFull) == mphDomain|mphFull {
				out.both[out.count/8] |= 1 << (out.count % 8)
			}
			out.Key(key(v), v&mphDomain == 0)
		}
	}
	return out.placeArena()
}
