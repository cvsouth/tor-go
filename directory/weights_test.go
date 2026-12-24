package directory

import (
	"maps"
	"testing"
)

// bandwidthWeights returns weights of 10000 for everything but the given ones.
func bandwidthWeights(others map[string]int64) map[string]int64 {
	weights := make(map[string]int64)
	for _, name := range []string{
		"Wgd", "Wgg", "Wgm", "Wmd", "Wmg", "Wme", "Wmm", "Wed", "Weg", "Wee", "Wem", "Wbd", "Wbg", "Wbe", "Wbm",
	} {
		weights[name] = 10000
	}
	maps.Copy(weights, others)
	return weights
}

// TestWeightedBandwidth checks that relays are weighted as in compute_weighted_bandwidths of C Tor.
func TestWeightedBandwidth(t *testing.T) {
	all := map[string]int64{
		"Wbd": 1, "Wbe": 2, "Wbg": 3, "Wbm": 4, "Wed": 5, "Wee": 6, "Weg": 7, "Wem": 8,
		"Wgd": 9, "Wgg": 10, "Wgm": 11, "Wmd": 12, "Wme": 13, "Wmg": 14, "Wmm": 15,
	}
	relays := []Relay{
		{Flags: RelayFlags{Guard: true, Exit: true}},
		{Flags: RelayFlags{Guard: true}},
		{Flags: RelayFlags{Exit: true}},
		{},
		{Flags: RelayFlags{Exit: true, BadExit: true}},
		{Flags: RelayFlags{Guard: true, Exit: true, BadExit: true}},
	}
	weighted := func(weights map[string]int64, position Position) (weighted [6]int64) {
		weight := (&Consensus{BandwidthWeights: weights}).WeightedBandwidth(position)
		for i, relay := range relays {
			relay.Bandwidth = 3
			weighted[i] = weight(&relay) / 3
		}
		return weighted
	}

	equal := [6]int64{1, 1, 1, 1, 1, 1}
	for _, tt := range []struct {
		position Position
		want     [6]int64
		one      string // One of its weights
	}{
		{AsGuard, [6]int64{9, 10, 0, 11, 11, 10}, "Wgm"},
		{AsMiddle, [6]int64{12, 14, 13, 15, 15, 14}, "Wmd"},
		{AsExit, [6]int64{5, 7, 6, 8, 8, 7}, "Weg"},
		{AsDirCache, [6]int64{1, 3, 2, 4, 4, 3}, "Wbe"},
	} {
		if got := weighted(all, tt.position); got != tt.want {
			t.Errorf("position %s: weights %v, want %v", tt.position, got, tt.want)
		}
		incomplete, negative := maps.Clone(all), maps.Clone(all)
		delete(incomplete, tt.one)
		negative[tt.one] = -1
		for name, weights := range map[string]map[string]int64{"none": nil, "one missing": incomplete, "one negative": negative} {
			if got := weighted(weights, tt.position); got != equal {
				t.Errorf("position %s, %s: weights %v, want equal ones", tt.position, name, got)
			}
		}
	}
}
