// Package check defines the compact record of one check.
package check

import (
	"encoding/binary"
	"fmt"
	"math"
	"sort"
	"time"
)

// Phase indexes.
const (
	DNS = iota
	TCP
	TLS
	TTFB
	Download
	Redirects
	Phases
)

// PhaseNames are the labels shown to people, in order.
var PhaseNames = [Phases]string{"DNS", "TCP", "TLS", "TTFB", "Download", "Redirects"}

// Size is the stored size of one check in bytes.
const Size = 16

// Failed marks a failed check. The other bits hold an HTTP status or a Code.
const Failed uint16 = 0x8000

const (
	CodeDNS uint16 = iota + 1
	CodeBlocked
	CodeConnect
	CodeTLS
	CodeTimeout
	CodeKeyword
	CodeProtocol
	CodeRedirect
)

// Check is one result. Phases are in milliseconds.
type Check struct {
	At     int64
	Phases [Phases]uint16
	Code   uint16
}

func (c Check) OK() bool { return c.Code&Failed == 0 }

func (c Check) Total() int { return Sum(c.Phases) }

func Sum(p [Phases]uint16) (t int) {
	for _, v := range p {
		t += int(v)
	}
	return
}

// Ms converts a duration to stored milliseconds.
func Ms(d time.Duration) uint16 {
	return uint16(min(max(d.Round(time.Millisecond).Milliseconds(), 0), math.MaxUint16))
}

// Reason explains a code in a few words.
func Reason(code uint16) string {
	switch c := code &^ Failed; c {
	case CodeDNS:
		return "Name could not be resolved"
	case CodeBlocked:
		return "Address is not allowed"
	case CodeConnect:
		return "Connection failed"
	case CodeTLS:
		return "Certificate or TLS error"
	case CodeTimeout:
		return "No response in time"
	case CodeKeyword:
		return "Text not found"
	case CodeProtocol:
		return "Invalid response"
	case CodeRedirect:
		return "Redirect refused"
	default:
		return fmt.Sprintf("Status %d", c)
	}
}

// Append adds the check to its hour's record.
func (c Check) Append(b []byte) []byte {
	b = binary.LittleEndian.AppendUint16(b, uint16(c.At%3600))
	for _, p := range c.Phases {
		b = binary.LittleEndian.AppendUint16(b, p)
	}
	return binary.LittleEndian.AppendUint16(b, c.Code)
}

// Decode reads all checks of an hour, given in Unix hours.
func Decode(hour int64, b []byte) []Check {
	out := make([]Check, 0, len(b)/Size)
	for ; len(b) >= Size; b = b[Size:] {
		c := Check{At: hour*3600 + int64(binary.LittleEndian.Uint16(b))}
		for i := range c.Phases {
			c.Phases[i] = binary.LittleEndian.Uint16(b[2+2*i:])
		}
		c.Code = binary.LittleEndian.Uint16(b[14:])
		out = append(out, c)
	}
	return out
}

// Tail decodes at most the last n complete records of an hour.
func Tail(hour int64, b []byte, n int) []Check {
	size := len(b) / Size
	return Decode(hour, b[(size-min(size, max(0, n)))*Size:])
}

// PackPhases and UnpackPhases store phases without time and code.
func PackPhases(p [Phases]uint16) []byte {
	b := make([]byte, 0, 2*Phases)
	for _, v := range p {
		b = binary.LittleEndian.AppendUint16(b, v)
	}
	return b
}

func UnpackPhases(b []byte) (p [Phases]uint16, ok bool) {
	if len(b) != 2*Phases {
		return p, false
	}
	for i := range p {
		p[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return p, true
}

// P95 returns the phases of the passing check at the 95th percentile (nearest
// rank), so the phases add up exactly to the percentile.
func P95(cs []Check) ([Phases]uint16, bool) {
	s, ok := Representatives(cs)
	return s[1].Phases, ok
}

// Representatives selects real checks at nearest ranks 50, 95 and 100.
// Sorting once keeps status, timestamp and all phases together.
func Representatives(cs []Check) ([3]Check, bool) {
	good := make([]Check, 0, len(cs))
	for _, c := range cs {
		if c.OK() {
			good = append(good, c)
		}
	}
	if len(good) == 0 {
		return [3]Check{}, false
	}
	sort.SliceStable(good, func(i, j int) bool { return good[i].Total() < good[j].Total() })
	n := len(good)
	return [3]Check{good[(n-1)/2], good[(n*95-1)/100], good[n-1]}, true
}
