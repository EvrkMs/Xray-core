package strmatcher

import (
	"encoding/binary"
	"strings"
)

// CompactMphBuilder builds a single-value matcher. It must not be copied after first use.
type CompactMphBuilder struct {
	data     []byte
	tags     []byte // two sets of MPH flags per byte, zero defaults to Domain
	count    int
	out      *MphValueMatcher
	fallback *MphMatcherGroup
	reserve  int
}

func NewCompactMphBuilder(size int) *CompactMphBuilder {
	return &CompactMphBuilder{out: NewMphValueMatcher(), reserve: min(max(size, 0), 64<<20)}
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
	for rec := range b.records {
		// The regular builder recreates the parent-only record for a leading dot.
		if rec&(mphFull|mphDomain) == 0 {
			continue
		}
		p := int(rec & mphOffMask)
		key, _ := compactKey(b.data[p:])
		b.addStock(key, rec&mphFull != 0)
	}
	b.data, b.tags = nil, nil
}

func compactKey(data []byte) ([]byte, int) {
	n, start := int(data[0]), 1
	if n == 255 {
		size, k := binary.Uvarint(data[1:])
		n = int(size)
		start += k
	}
	return data[start : start+n], start + n
}

// Key normalizes and adds a full or suffix pattern with value zero.
func (b *CompactMphBuilder) Key(k []byte, full bool) {
	for _, c := range k {
		if c >= 128 || (c >= 'A' && c <= 'Z') {
			k = []byte(strings.ToLower(string(k)))
			break
		}
	}

	// Include both lengths, the extra parent-only record in the offset limit.
	parent := len(k) > 0 && k[0] == '.'
	size := int64(len(k)) + 1 + binary.MaxVarintLen32
	if parent {
		size *= 2
	}
	if b.fallback == nil && int64(len(b.data))+size > mphOffMask {
		b.convert()
	}
	if b.fallback != nil {
		b.addStock(k, full)
		return
	}
	flag := uint32(mphDomain)
	if full {
		flag = mphFull
	}
	b.record(k, flag)
	if parent {
		b.record(k[1:], mphParent)
	}
}

func (b *CompactMphBuilder) record(k []byte, flag uint32) {
	if b.data == nil {
		b.data = make([]byte, 0, b.reserve+8)
	}
	if flag != mphDomain {
		i := b.count / 2
		if i >= len(b.tags) {
			b.tags = append(b.tags, make([]byte, i+1-len(b.tags))...)
		}
		b.tags[i] |= byte(flag>>29) << uint(4*(b.count%2))
	}
	b.count++
	if len(k) < 255 {
		b.data = append(b.data, byte(len(k)))
	} else {
		b.data = binary.AppendUvarint(append(b.data, 255), uint64(len(k)))
	}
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

func (b *CompactMphBuilder) records(yield func(uint32) bool) {
	for i, p := 0, 0; p < len(b.data); i++ {
		flag := uint32(0)
		if i/2 < len(b.tags) {
			flag = uint32((b.tags[i/2]>>uint(4*(i%2)))&7) << 29
		}
		if flag == 0 {
			flag = mphDomain
		}
		if !yield(uint32(p) | flag) {
			return
		}
		_, size := compactKey(b.data[p:])
		p += size
	}
}

func (b *CompactMphBuilder) placeArena() (*MphMatcherGroup, error) {
	g := NewMphMatcherGroup()
	g.sizeTables(b.count)
	// Records already have their final layout. The matcher owns the buffer after Finish.
	g.setArena(b.data)
	unique, err := g.place(b.count, nil, b.records)
	if err != nil {
		return nil, err
	}
	if len(unique) == 0 {
		return g, nil
	}

	// Repack only when more than 1/64 of the records were redundant.
	out := NewCompactMphBuilder(0)

	for _, rec := range unique {
		_, n := compactKey(b.data[rec&mphOffMask:])
		out.reserve += n
	}
	for _, rec := range unique {
		out.record([]byte(g.recKey(rec)), rec&^uint32(mphOffMask))
	}
	return out.placeArena()
}
