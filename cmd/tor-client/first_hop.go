package main

import (
	"fmt"
	"sync"
	"time"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/link"
)

// reusedLinkTimeout limits the wait for the guard to create a circuit on a link
// that was open before. It is short because the link may have died unnoticed, and
// the next attempt uses a new one. But it is longer than it takes for the link to
// count as silent, so that the next attempt is made after the guard was blamed for that.
var reusedLinkTimeout = 12 * time.Second // Changed by tests

// firstHop is a circuit that ends at the guard, before it is extended.
type firstHop struct {
	*circuit.Circuit
	share *link.Share
	once  sync.Once
}

// Close ends the circuit and gives up its share of the link, which stays open for
// other circuits. It does not wait, because telling a guard that has stopped
// reading can take a minute.
func (h *firstHop) Close() error {
	h.once.Do(func() {
		go func() {
			_ = h.Destroy()
			h.share.Release()
		}()
	})
	return nil
}

// createFirstHop creates a circuit to the guard, on the link that the client has to
// it or else on a new one. It makes sure that the relay is the guard.
func (cb *circuitBuilder) createFirstHop(guard *directory.Relay) (*firstHop, error) {
	began := time.Now()
	share, err := cb.links.Get(link.Relay{
		Addr:      fmt.Sprintf("%s:%d", guard.Address, guard.ORPort),
		Identity:  guard.Identity,
		Ed25519ID: guard.Ed25519ID,
	}, cb.logger)
	if err != nil {
		cb.guards.Failed(guard.Identity, began)
		return nil, fmt.Errorf("guard handshake: %w", err)
	}

	timeout := circuit.CreateTimeout
	if share.Reused {
		timeout = reusedLinkTimeout
	}
	c, err := circuit.CreateWithin(timeout, share.Link, relayInfoFromConsensus(guard), cb.logger)
	if err != nil {
		if share.CreateFailed() {
			cb.guards.Failed(guard.Identity, began)
		}
		share.Release()
		return nil, fmt.Errorf("circuit create: %w", err)
	}
	share.Created()
	return &firstHop{Circuit: c, share: share}, nil
}
