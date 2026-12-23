package socks

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cvsouth/tor-go/circpool"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/stream"
)

const (
	// maxAttempts is how many circuits a connection is tried on.
	maxAttempts = 3
	// retryWindow is how long new attempts are started. It leaves the last one
	// enough time to finish within the client's two minutes.
	retryWindow = 45 * time.Second
)

// Reasons in a RELAY_END message for which another exit may still be able to
// make the connection (tor-spec, "Closing streams").
const (
	endReasonExitPolicy    = 4
	endReasonTimeout       = 7
	endReasonHibernating   = 9
	endReasonResourceLimit = 11
)

// openStream opens a stream to target. If a circuit turns out not to be up to
// it, openStream tries others. If it fails, it also returns the SOCKS reply.
func (s *Server) openStream(req circpool.Request, target string) (*stream.Stream, byte, error) {
	start := time.Now()
	var tried []*circuit.Circuit
	var lastErr error
	for len(tried) < maxAttempts && time.Since(start) < retryWindow {
		circ, err := s.getCircuit(req)
		if err != nil {
			if lastErr == nil {
				return nil, 0x01, fmt.Errorf("get circuit: %w", err) // General failure
			}
			lastErr = errors.Join(lastErr, err)
			break
		}
		if slices.Contains(tried, circ) {
			break
		}
		tried = append(tried, circ)

		torStream, err := stream.Begin(circ, target)
		if err == nil {
			return torStream, 0x00, nil
		}
		lastErr = err
		if !s.shouldRetry(req, circ, err) {
			break
		}
	}
	return nil, 0x04, fmt.Errorf("stream begin: %w", lastErr) // Host unreachable
}

func (s *Server) getCircuit(req circpool.Request) (*circuit.Circuit, error) {
	if s.Assigner != nil {
		return s.Assigner.Assign(req)
	}
	return s.GetCirc(req.Host)
}

// shouldRetry decides whether a stream that could not be opened on circ should be
// tried on another circuit, and tells the assigner what is wrong with this one.
func (s *Server) shouldRetry(req circpool.Request, circ *circuit.Circuit, err error) bool {
	reason, ended := endReason(err)
	if !ended {
		// Not even a refusal came back, so the circuit itself may be broken.
		// Like C Tor, put no more streams on it.
		if s.Assigner != nil {
			s.Assigner.Retire(circ)
		}
		return true
	}
	switch reason {
	case endReasonExitPolicy, endReasonTimeout, endReasonHibernating, endReasonResourceLimit:
		if s.Assigner != nil {
			s.Assigner.Refused(req, circ)
		}
		return true
	}
	return false // the destination's own answer, such as "connection refused"
}

// endReason returns the reason from the RELAY_END message that made stream.Begin
// fail with err. The error only has it in its text.
func endReason(err error) (reason uint8, ok bool) {
	_, text, found := strings.Cut(err.Error(), "RELAY_END reason=")
	if !found {
		return 0, false
	}
	if _, err := fmt.Sscanf(text, "%d", &reason); err != nil {
		return 0, false
	}
	return reason, true
}
