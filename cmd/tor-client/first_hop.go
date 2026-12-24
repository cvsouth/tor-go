package main

import (
	"fmt"
	"sync"
	"time"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/link"
	"github.com/cvsouth/tor-go/pathselect"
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
// other circuits. It does not wait until the guard has been told, which can take a
// second if the guard has stopped reading.
func (h *firstHop) Close() error {
	h.once.Do(func() {
		go func() {
			_ = h.Destroy()
			h.share.Release()
		}()
	})
	return nil
}

// openLink returns a share in the link that the client has to the guard or bridge, or else
// in a new one. It makes sure that the relay is the right one.
func (cb *circuitBuilder) openLink(guard *pathselect.FirstHop) (*link.Share, error) {
	if b := cb.bridges[guard.Addr]; b != nil {
		return b.openLink(&cb.links, cb.logger)
	}
	return cb.links.Get(link.Relay{
		Addr:      guard.Addr.String(),
		Identity:  guard.Identity,
		Ed25519ID: guard.Ed25519ID,
	}, cb.logger)
}

// createFirstHop creates a circuit to the guard or bridge.
func (cb *circuitBuilder) createFirstHop(guard *pathselect.FirstHop) (*firstHop, error) {
	began := time.Now()
	share, err := cb.openLink(guard)
	if err != nil {
		cb.guards.Failed(guard, began)
		return nil, fmt.Errorf("guard handshake: %w", err)
	}

	timeout := circuit.CreateTimeout
	if share.Reused {
		timeout = reusedLinkTimeout
	}
	c, err := cb.create(timeout, share.Link, guard)
	if err != nil {
		if share.CreateFailed() && !cb.bridges[guard.Addr].refused(guard.Relay) {
			cb.guards.Failed(guard, began)
		}
		share.Release()
		return nil, fmt.Errorf("circuit create: %w", err)
	}
	share.Created()
	cb.bridges[guard.Addr].created(guard.Relay)
	return &firstHop{Circuit: c, share: share}, nil
}

func (cb *circuitBuilder) create(timeout time.Duration, l *link.Link, guard *pathselect.FirstHop) (*circuit.Circuit, error) {
	if !guard.HasNtorKey { // It is a bridge that the client does not have the descriptor of
		return circuit.CreateFast(timeout, l, guard.Addr.String(), cb.logger)
	}
	info := relayInfoFromConsensus(guard.Relay)
	info.Address, info.ORPort = guard.Addr.Addr().String(), guard.Addr.Port()
	return circuit.CreateWithin(timeout, l, info, cb.logger)
}
