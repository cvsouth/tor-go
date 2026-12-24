package socks

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Types of questions, and the class that all of them have (RFC 1035 and 3596).
const (
	typeA     = 1
	typePTR   = 12 // the name of an address
	typeAAAA  = 28
	typeSVCB  = 64 // for services in general
	typeHTTPS = 65 // the same for web sites
	classINET = 1
)

// Flags of a DNS message. An answer has its code in the lowest bits.
const (
	flagAnswer    = 0x8000
	flagsOpcode   = 0x7800 // 0 for an ordinary question
	flagsEcho     = 0x0110 // recursion desired, checking disabled: an answer repeats them
	flagRecursion = 0x0080 // recursion available
)

// Codes of an answer.
const (
	codeSuccess     = 0
	codeBadFormat   = 1
	codeFailure     = 2
	codeNoName      = 3 // the name does not exist
	codeUnsupported = 4
)

// answerTTL is for how many seconds an answer can be used again. C Tor's exits give the same
// for every name. With a higher one from the exit, a wrong answer would last longer.
const answerTTL = 60

// question is a DNS question from an application.
type question struct {
	id, flags   uint16
	name        string // without the dot at the end
	kind, class uint16
	text        string // name, kind and class, as the application wrote them
}

// parseQuestion returns the question in a message. ok is false if that is not a message
// with one question, as all are that programs send.
func parseQuestion(msg []byte) (q question, ok bool) {
	// ID(2) FLAGS(2) QUESTIONS(2) ANSWERS(2) AUTHORITIES(2) OTHERS(2), and the question:
	// NAME TYPE(2) CLASS(2)
	if len(msg) < 12 || binary.BigEndian.Uint16(msg[4:]) != 1 {
		return question{}, false
	}
	q.id, q.flags = binary.BigEndian.Uint16(msg), binary.BigEndian.Uint16(msg[2:])
	name, size, ok := decodeName(msg[12:])
	end := 12 + size + 4
	if !ok || end > len(msg) || q.flags&flagAnswer != 0 {
		return question{}, false
	}
	q.name, q.text = name, string(msg[12:end])
	q.kind, q.class = binary.BigEndian.Uint16(msg[end-4:]), binary.BigEndian.Uint16(msg[end-2:])
	return q, true
}

// result is what has been found out for a question.
type result struct {
	code  uint16
	addrs []netip.Addr
	name  string
}

// answer returns the message that answers q. It has one record at most, like those of C Tor.
func (q question) answer(r result) []byte {
	var record []byte
	if q.kind == typePTR {
		record = encodeName(r.name)
	} else if i := slices.IndexFunc(r.addrs, func(a netip.Addr) bool { return a.Is4() == (q.kind == typeA) }); i >= 0 {
		record = r.addrs[i].AsSlice()
	}
	records := uint16(min(len(record), 1))

	var msg []byte
	flags := flagAnswer | q.flags&(flagsOpcode|flagsEcho) | flagRecursion | r.code
	for _, field := range []uint16{q.id, flags, 1, records, 0, 0} {
		msg = binary.BigEndian.AppendUint16(msg, field)
	}
	msg = append(msg, q.text...)
	if records == 0 {
		return msg
	}
	msg = append(msg, 0xc0, 12)                  // the name is the one at offset 12,
	msg = append(msg, q.text[len(q.text)-4:]...) // and type and class are those of the question
	msg = binary.BigEndian.AppendUint32(msg, answerTTL)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(record)))
	return append(msg, record...)
}

// decodeName returns the name at the beginning of b, and how long it is there. It consists
// of labels, each with its length before it, and a 0.
func decodeName(b []byte) (name string, size int, ok bool) {
	var labels []string
	for size < len(b) && b[size] != 0 {
		label := b[size+1:]
		length := int(b[size])
		if length > 63 || length > len(label) { // 192 and more refer to another name
			return "", 0, false
		}
		// With a dot in it, a label would look like two.
		labels = append(labels, strings.ReplaceAll(string(label[:length]), ".", `\.`))
		size += 1 + length
	}
	size++
	return strings.Join(labels, "."), size, size <= min(len(b), maxHostLen)
}

// encodeName is the reverse of decodeName. It returns nil if there is no such name.
func encodeName(name string) []byte {
	var b []byte
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	if len(b) >= maxHostLen {
		return nil
	}
	return append(b, 0)
}

// reverseNetwork returns the network that a name belongs to under which DNS has the names of
// addresses: 192.0.2.1/32 for 1.2.0.192.in-addr.arpa, and 192.0.2.0/24 for
// 2.0.192.in-addr.arpa and for a.2.0.192.in-addr.arpa. whole is whether the name is just that
// of an address.
func reverseNetwork(name string) (network netip.Prefix, whole bool) {
	name = strings.ToLower(name)
	b, base, bits := make([]byte, 4), 10, 8 // for each label
	digits, ok := strings.CutSuffix(name, ".in-addr.arpa")
	if !ok {
		b, base, bits = make([]byte, 16), 16, 4
		if digits, ok = strings.CutSuffix(name, ".ip6.arpa"); !ok {
			return netip.Prefix{}, false
		}
	}
	labels, known := strings.Split(digits, "."), 0
	for _, label := range slices.Backward(labels) {
		n, err := strconv.ParseUint(label, base, bits)
		if err != nil || label != strconv.FormatUint(n, base) || known == 8*len(b) {
			break
		}
		b[known/8] |= byte(n << (8 - bits - known%8))
		known += bits
	}
	addr, _ := netip.AddrFromSlice(b)
	return netip.PrefixFrom(addr, known), known == 8*len(b) && known == bits*len(labels)
}
