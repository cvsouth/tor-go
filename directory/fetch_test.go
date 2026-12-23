package directory

import (
	"crypto/sha3"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func TestFetchConsensusNilCircuit(t *testing.T) {
	_, err := FetchConsensus(nil)
	if err == nil {
		t.Fatal("expected error for nil circuit")
	}
	if !strings.Contains(err.Error(), "fetch consensus") {
		t.Fatalf("expected wrapped error, got: %v", err)
	}
}

// datedConsensus returns the text of a consensus that became valid at this time, up to the
// signatures, and the rest of it.
func datedConsensus(validAfter time.Time) (signed, signatures string) {
	const layout = "2006-01-02 15:04:05"
	validAfter = validAfter.UTC().Truncate(time.Second)
	return fmt.Sprintf("network-status-version 3 microdesc\nvalid-after %s\nfresh-until %s\nvalid-until %s\ndirectory-signature ",
		validAfter.Format(layout), validAfter.Add(time.Hour).Format(layout), validAfter.Add(3*time.Hour).Format(layout)), "A B\nx\n"
}

func TestFetchNewerConsensus(t *testing.T) {
	validAfter := time.Now().Add(-2 * time.Hour)
	signed, signatures := datedConsensus(validAfter)
	current, err := ParseConsensus(signed + signatures)
	if err != nil {
		t.Fatal(err)
	}
	newerSigned, newerSignatures := datedConsensus(validAfter.Add(time.Hour))
	newer := newerSigned + newerSignatures
	diff := makeDiff(signed, newer, "5,$d\n2,4c\n"+strings.SplitAfterN(newer, "\n", 2)[1]+".\n")

	const encodings = "Accept-Encoding: deflate, gzip, identity"
	held := fmt.Sprintf("If-Modified-Since: %s\r\n%s\r\nX-Or-Diff-From-Consensus: %X",
		validAfter.Add(3*time.Minute).UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"), encodings, sha3.Sum256([]byte(signed)))
	for _, tc := range []struct {
		name     string
		current  *Consensus
		response string
		want     string
		err      error // nil for any, if want is empty
	}{
		{"diff", current, "200 OK\r\n\r\n" + diff, newer, nil},
		{"whole consensus", current, "200 OK\r\n\r\n" + newer, newer, nil},
		{"diff that does not fit", current, "200 OK\r\n\r\n" + strings.Replace(diff, "2,4c", "2,3c", 1), "", ErrBadDiff},
		{"diff to another one", current, "200 OK\r\n\r\n" + makeDiff("other", newer, "1d\n"), "", ErrBadDiff},
		{"nothing newer", current, "304 Not modified\r\n\r\n", "", ErrNotModified},
		{"busy", current, "503 Directory busy\r\n\r\n", "", nil},
		{"no consensus yet", nil, "200 OK\r\n\r\n" + newer, newer, nil},
		{"nothing newer than none", nil, "304 Not modified\r\n\r\n", "", nil},
		{"no signed text", &Consensus{ValidAfter: validAfter}, "304 Not modified\r\n\r\n", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			circ, dir := newFakeDirectory(t, func(_ string, w io.Writer) {
				_, _ = io.WriteString(w, "HTTP/1.0 "+tc.response)
			})
			got, err := FetchNewerConsensus(circ, tc.current)
			if got != tc.want || (err == nil) != (tc.want != "") || !errors.Is(err, tc.err) && tc.err != nil {
				t.Errorf("got %q, %v; want %q, %v", got, err, tc.want, tc.err)
			}
			if tc.err == nil && (errors.Is(err, ErrNotModified) || errors.Is(err, ErrBadDiff)) {
				t.Errorf("got the error %v", err)
			}
			want := encodings
			if tc.current == current {
				want = held
			}
			if want = "Host: \r\n" + want; dir.headers[0] != want {
				t.Errorf("sent the headers %q, want %q", dir.headers[0], want)
			}
		})
	}
}

func TestHolding(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	consensus := func(age, interval time.Duration, params map[string]int64) *Consensus {
		validAfter := now.Add(-age)
		return &Consensus{ValidAfter: validAfter, FreshUntil: validAfter.Add(interval), Params: params, signed: "signed text"}
	}
	param := func(hours int64) map[string]int64 {
		return map[string]int64{"try-diff-for-consensus-newer-than": hours}
	}
	hash := fmt.Sprintf("%X", sha3.Sum256([]byte("signed text")))
	for _, tc := range []struct {
		name  string
		held  *Consensus
		delay time.Duration
		hash  string
	}{
		{"usual", consensus(2*time.Hour, time.Hour, nil), 3 * time.Minute, hash},
		{"short interval", consensus(time.Minute, time.Minute, nil), 30 * time.Second, hash},
		{"no interval", consensus(time.Minute, 0, nil), 3 * time.Minute, hash},
		{"slow clock", consensus(-5*time.Hour, time.Hour, nil), 3 * time.Minute, hash},
		{"72 hours old", consensus(72*time.Hour, time.Hour, nil), 3 * time.Minute, hash},
		{"older", consensus(72*time.Hour+time.Second, time.Hour, nil), 3 * time.Minute, ""},
		{"older than the parameter", consensus(3*time.Hour, time.Hour, param(2)), 3 * time.Minute, ""},
		{"not older than the parameter", consensus(80*time.Hour, time.Hour, param(100)), 3 * time.Minute, hash},
		{"parameter too large", consensus(8193*time.Hour, time.Hour, param(1<<40)), 3 * time.Minute, ""},
		{"parameter too small", consensus(0, time.Hour, param(-5)), 3 * time.Minute, hash},
	} {
		got := holding(tc.held, now)
		if want := tc.held.ValidAfter.Add(tc.delay); !got.modifiedSince.Equal(want) || got.hash != tc.hash {
			t.Errorf("%s: got %+v, want %v and %q", tc.name, got, want, tc.hash)
		}
	}
	if got := holding(nil, now); got != (heldConsensus{}) {
		t.Errorf("no consensus: got %+v", got)
	}
}

// TestCachedConsensusTakesDiffs verifies that the cache returns a consensus exactly as it
// was saved, so that the first download after a start can be a diff too.
func TestCachedConsensusTakesDiffs(t *testing.T) {
	signed, signatures := datedConsensus(time.Now())
	signed = strings.Replace(signed, "fresh-until", "client-versions \r\nunknown <&>\u2028\xff\x00 \t\nfresh-until", 1)
	saved, err := ParseConsensus(signed + signatures)
	if err != nil {
		t.Fatal(err)
	}
	cache := &Cache{Dir: t.TempDir()}
	if _, err := cache.SaveNewestConsensus(signed+signatures, saved, nil); err != nil {
		t.Fatal(err)
	}
	text, ok := cache.LoadConsensus()
	loaded, err := ParseConsensus(text)
	if !ok || err != nil || text != signed+signatures {
		t.Fatalf("got %q, %t, %v; want %q", text, ok, err, signed+signatures)
	}
	if got, want := holding(loaded, time.Now()).hash, fmt.Sprintf("%X", sha3.Sum256([]byte(signed))); got != want {
		t.Errorf("asks for a diff to %s, want %s", got, want)
	}
}
