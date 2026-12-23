package directory

import (
	"crypto/sha3"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/cvsouth/tor-go/circuit"
)

const consensusPath = "/tor/status-vote/current/consensus-microdesc"

// ErrNotModified reports that a directory says that it has no newer consensus than the
// client. Nothing proves that, so it is worth no more than being sent an old one.
var ErrNotModified = errors.New("the directory has no newer consensus")

// FetchConsensus fetches the microdescriptor consensus via a BEGIN_DIR stream
// over the given circuit. The circuit's last hop must support directory requests
// (e.g., a directory authority).
//
// The result is not verified. Check it with ValidateSignatures and ValidateFreshness.
func FetchConsensus(circ *circuit.Circuit) (string, error) {
	body, err := FetchViaBeginDir(circ, consensusPath, maxConsensusBytes)
	if err != nil {
		return "", fmt.Errorf("fetch consensus: %w", err)
	}
	return string(body), nil
}

// FetchNewerConsensus is FetchConsensus for a client that already has a consensus, as
// returned by ParseConsensus. The directory can then send only what has changed, which
// is much less. The result is the whole new consensus, and is not verified either.
//
// The error is ErrNotModified if the directory says that it has no newer one, and
// ErrBadDiff if what it sent does not fit the current one. In the second case, ask
// another directory for the whole consensus with FetchConsensus.
func FetchNewerConsensus(circ *circuit.Circuit, current *Consensus) (string, error) {
	held := holding(current, time.Now())
	if held == (heldConsensus{}) {
		return FetchConsensus(circ)
	}
	body, err := fetchViaBeginDir(circ, consensusPath, held, maxConsensusBytes, time.Now().Add(fetchTimeout))
	if errors.Is(err, statusError(http.StatusNotModified)) {
		return "", ErrNotModified
	}
	if err != nil {
		return "", fmt.Errorf("fetch consensus: %w", err)
	}
	text := string(body)
	if !strings.HasPrefix(text, diffHeader) {
		return text, nil
	}
	return applyConsensusDiff(current.signed, text)
}

// heldConsensus is what a request for a consensus says about the one that the client
// has. It is empty if the client has none.
type heldConsensus struct {
	modifiedSince time.Time // The directory need not send one that became valid before
	hash          string    // The directory may send a diff to the one with this hash
}

// holding returns what C Tor says about a consensus that it has (see
// dir_consensus_request_set_additional_headers there).
func holding(c *Consensus, now time.Time) heldConsensus {
	if c == nil || c.signed == "" {
		return heldConsensus{}
	}
	delay := 3 * time.Minute
	if interval := c.FreshUntil.Sub(c.ValidAfter); interval > 0 {
		delay = min(delay, interval/2)
	}
	held := heldConsensus{modifiedSince: c.ValidAfter.Add(delay)}
	if !c.ValidAfter.Before(now.Add(-c.maxDiffAge())) {
		held.hash = fmt.Sprintf("%X", sha3.Sum256([]byte(c.signed)))
	}
	return held
}
