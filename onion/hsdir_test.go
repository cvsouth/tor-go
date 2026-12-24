package onion

import (
	"bytes"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/directory"
)

func makeTestRelay(id byte, hsdir bool) directory.Relay {
	var ed [32]byte
	ed[0] = id
	return directory.Relay{
		Nickname:   string(rune('A' + id)),
		HasEd25519: true,
		Ed25519ID:  ed,
		Flags: directory.RelayFlags{
			HSDir:   hsdir,
			Running: true,
			Valid:   true,
		},
	}
}

func TestServiceIndex(t *testing.T) {
	var blindedKey [32]byte
	blindedKey[0] = 0x42

	idx1 := serviceIndex(blindedKey, 1, 1440, 16904)
	idx2 := serviceIndex(blindedKey, 2, 1440, 16904)

	// Different replicas should give different indices.
	if idx1 == idx2 {
		t.Fatal("different replicas should produce different service indices")
	}

	// Deterministic.
	idx1b := serviceIndex(blindedKey, 1, 1440, 16904)
	if idx1 != idx1b {
		t.Fatal("serviceIndex should be deterministic")
	}
}

func TestRelayIndex(t *testing.T) {
	nodeID := make([]byte, 32)
	nodeID[0] = 0x01
	srv := make([]byte, 32)
	srv[0] = 0xAA

	idx := relayIndex(nodeID, srv, 16904, 1440)
	if idx == [32]byte{} {
		t.Fatal("relay index should not be zero")
	}

	// Different SRV gives different index.
	srv2 := make([]byte, 32)
	srv2[0] = 0xBB
	idx2 := relayIndex(nodeID, srv2, 16904, 1440)
	if idx == idx2 {
		t.Fatal("different SRV should give different relay index")
	}
}

func TestSelectHSDirs(t *testing.T) {
	// Create a consensus with several HSDir relays.
	c := &directory.Consensus{
		ValidAfter:             time.Date(2020, 1, 1, 14, 0, 0, 0, time.UTC),
		SharedRandCurrentValue: make([]byte, 32),
	}
	for i := byte(0); i < 20; i++ {
		c.Relays = append(c.Relays, makeTestRelay(i, true))
	}

	var blindedKey [32]byte
	blindedKey[0] = 0x42

	result, err := SelectHSDirs(c, blindedKey, 16904, 1440, c.SharedRandCurrentValue)
	if err != nil {
		t.Fatalf("SelectHSDirs: %v", err)
	}

	// Should get up to hsdirNReplicas * hsdirSpreadFetch = 6 relays (minus dedup).
	if len(result) == 0 {
		t.Fatal("expected at least one HSDir")
	}
	if len(result) > hsdirNReplicas*hsdirSpreadFetch {
		t.Fatalf("too many HSDirs: %d", len(result))
	}

	// No duplicates.
	seen := make(map[byte]bool)
	for _, r := range result {
		if seen[r.Ed25519ID[0]] {
			t.Fatalf("duplicate HSDir: %d", r.Ed25519ID[0])
		}
		seen[r.Ed25519ID[0]] = true
	}
}

// TestSelectHSDirsParams checks that the consensus sets how many HSDirs a client asks,
// within C Tor's limits.
func TestSelectHSDirsParams(t *testing.T) {
	for _, tc := range []struct{ replicas, spread, want int64 }{{4, 2, 8}, {0, 7, 7}, {17, 2, 32}, {3, 0, 3}, {1, 129, 128}} {
		c := simConsensus(200)
		c.Params = map[string]int64{"hsdir_n_replicas": tc.replicas, "hsdir_spread_fetch": tc.spread}
		result, err := SelectHSDirs(c, [32]byte{0x42}, 16904, 1440, make([]byte, 32))
		if err != nil || int64(len(result)) != tc.want {
			t.Errorf("%d replicas and a spread of %d: %d HSDirs, %v; want %d", tc.replicas, tc.spread, len(result), err, tc.want)
		}
	}
}

func TestSelectHSDirsNoHSDir(t *testing.T) {
	c := &directory.Consensus{
		SharedRandCurrentValue: make([]byte, 32),
	}
	// Add relays without HSDir flag.
	for i := byte(0); i < 5; i++ {
		c.Relays = append(c.Relays, makeTestRelay(i, false))
	}

	var blindedKey [32]byte
	_, err := SelectHSDirs(c, blindedKey, 16904, 1440, c.SharedRandCurrentValue)
	if err == nil {
		t.Fatal("expected error with no HSDir relays")
	}
}

func TestSelectHSDirsNoSRV(t *testing.T) {
	c := &directory.Consensus{}
	var blindedKey [32]byte
	_, err := SelectHSDirs(c, blindedKey, 16904, 1440, nil)
	if err == nil {
		t.Fatal("expected error with no SRV")
	}
}

func TestGetSRVForClient(t *testing.T) {
	current := bytes.Repeat([]byte{0xAA}, 32)
	previous := bytes.Repeat([]byte{0xBB}, 32)

	// Hour >= 12: use current SRV.
	c := &directory.Consensus{
		ValidAfter:              time.Date(2020, 1, 1, 14, 0, 0, 0, time.UTC),
		SharedRandCurrentValue:  current,
		SharedRandPreviousValue: previous,
	}
	srv, err := GetSRVForClient(c)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(srv, current) {
		t.Fatal("hour>=12 should use current SRV")
	}

	// Hour < 12: use previous SRV.
	c.ValidAfter = time.Date(2020, 1, 1, 6, 0, 0, 0, time.UTC)
	srv, err = GetSRVForClient(c)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(srv, previous) {
		t.Fatal("hour<12 should use previous SRV")
	}

	// Time periods of 6 hours begin at 0:00, 6:00, 12:00 and 18:00, and those of 2 days on
	// 1 and 3 January 2020 at 12:00.
	for _, tc := range []struct {
		day, hour int
		interval  int64
		want      []byte
	}{{1, 5, 360, previous}, {1, 6, 360, current}, {1, 14, 2880, current}, {2, 14, 2880, previous}, {3, 11, 2880, previous}, {3, 12, 2880, current}} {
		c.ValidAfter = time.Date(2020, 1, tc.day, tc.hour, 0, 0, 0, time.UTC)
		c.Params = map[string]int64{"hsdir_interval": tc.interval}
		if srv, err := GetSRVForClient(c); err != nil || !bytes.Equal(srv, tc.want) {
			t.Errorf("day %d, hour %d, periods of %d minutes: got %x, %v; want %x", tc.day, tc.hour, tc.interval, srv, err, tc.want)
		}
	}
}

func TestPickRandomHSDir(t *testing.T) {
	relays := []*directory.Relay{
		{Nickname: "A"},
		{Nickname: "B"},
		{Nickname: "C"},
	}
	r, err := PickRandomHSDir(relays)
	if err != nil {
		t.Fatal(err)
	}
	if r == nil {
		t.Fatal("expected non-nil relay")
	}
}

func TestPickRandomHSDirEmpty(t *testing.T) {
	_, err := PickRandomHSDir(nil)
	if err == nil {
		t.Fatal("expected error for empty list")
	}
}

func TestSelectHSDirsSmallRing(t *testing.T) {
	for n := 1; n <= 8; n++ {
		done := make(chan []*directory.Relay, 1)
		go func() {
			result, _ := SelectHSDirs(simConsensus(n), [32]byte{0x42}, 16904, 1440, make([]byte, 32))
			done <- result
		}()
		select {
		case result := <-done:
			seen := make(map[*directory.Relay]bool)
			for _, r := range result {
				seen[r] = true
			}
			want := min(n, hsdirNReplicas*hsdirSpreadFetch)
			if len(result) != want || len(seen) != want {
				t.Errorf("%d HSDirs: selected %d, %d of them distinct; want %d", n, len(result), len(seen), want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%d HSDirs: SelectHSDirs does not return", n)
		}
	}
}

func TestGetSRVForClientDisaster(t *testing.T) {
	current := bytes.Repeat([]byte{0xAA}, 32)
	previous := bytes.Repeat([]byte{0xBB}, 32)
	// SHA3-256("shared-random-disaster" | INT_8(1440) | INT_8(18262)), computed
	// with Python's hashlib. Both times are in time period 18262.
	disaster := mustDecodeHex("9e1b580dde49a2826daabfb4d6480b927c77ad35fedc81a0be72a0db63b9a989")

	afternoon := time.Date(2020, 1, 1, 14, 0, 0, 0, time.UTC)
	morning := time.Date(2020, 1, 2, 6, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name              string
		at                time.Time
		current, previous []byte
		want              []byte
	}{
		{"current needed, none", afternoon, nil, nil, disaster},
		{"current needed, only previous", afternoon, nil, previous, disaster},
		{"previous needed, none", morning, nil, nil, disaster},
		{"previous needed, only current", morning, current, nil, disaster},
		{"current needed, previous missing", afternoon, current, nil, current},
		{"previous needed, current missing", morning, nil, previous, previous},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv, err := GetSRVForClient(&directory.Consensus{
				ValidAfter: tt.at, SharedRandCurrentValue: tt.current, SharedRandPreviousValue: tt.previous,
			})
			if err != nil || !bytes.Equal(srv, tt.want) {
				t.Errorf("got %x, %v; want %x", srv, err, tt.want)
			}
		})
	}
}
