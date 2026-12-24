package directory

// Position is what a relay is chosen for. Its value is the letter that stands for it in the
// names of the bandwidth weights.
type Position string

const (
	AsGuard    Position = "g"
	AsMiddle   Position = "m"
	AsExit     Position = "e"
	AsDirCache Position = "b" // The last hop of a circuit for directory requests
)

// WeightedBandwidth returns a function that weights the bandwidth of a relay for the position.
// Clients choose relays in proportion to that. The weights depend on what else a relay can be
// used for: if there are few exits, for example, these are not to spend their bandwidth as
// middle relays.
//
// As in C Tor, a relay with the BadExit flag does not count as an exit, and all weights are
// equal if the consensus lacks one of those for the position.
func (c *Consensus) WeightedBandwidth(position Position) func(*Relay) int64 {
	var weights [4]int64 // for relays that are neither exit nor guard, exits, guards, and both
	for i, kind := range [...]string{"m", "e", "g", "d"} {
		if position == AsGuard && kind == "e" {
			continue // There is no such weight, as these are no guards
		}
		weight, ok := c.BandwidthWeights["W"+string(position)+kind]
		if !ok || weight < 0 {
			return func(r *Relay) int64 { return r.Bandwidth }
		}
		weights[i] = weight
	}
	return func(r *Relay) int64 {
		i := 0
		if r.Flags.Exit && !r.Flags.BadExit {
			i = 1
		}
		if r.Flags.Guard {
			i += 2
		}
		return r.Bandwidth * weights[i]
	}
}
