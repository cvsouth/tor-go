package socks

import (
	"errors"
	"fmt"
	"slices"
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
// make the connection (tor-spec, "Closing streams"). C Tor tries again for the
// same ones, except for a timeout.
const (
	endReasonMisc          = 1
	endReasonResolveFailed = 2
	endReasonRefused       = 3 // the exception: an answer of the destination, so the exit works
	endReasonExitPolicy    = 4
	endReasonTimeout       = 7
	endReasonNoRoute       = 8
	endReasonHibernating   = 9
	endReasonResourceLimit = 11
)

// openStream opens a stream to target. If a circuit turns out not to be up to
// it, openStream tries others. If it fails, it also returns the SOCKS reply.
func (s *Server) openStream(req circpool.Request, target string) (*stream.Stream, byte, error) {
	start := time.Now()
	var lastErr error
	var unresolved []*circuit.Circuit // those whose exits could not resolve the name
	resolvable := false               // whether another exit could
	defer func() {
		for _, circ := range unresolved {
			if s.Assigner != nil {
				s.Assigner.Unresolved(req, circ, resolvable)
			}
		}
	}()
	for len(req.Avoid) < maxAttempts && time.Since(start) < retryWindow {
		circ, err := s.getCircuit(req)
		if err != nil {
			if errors.Is(err, circpool.ErrNoExit) {
				return nil, 0x02, err // Connection not allowed
			}
			if lastErr == nil {
				return nil, 0x01, fmt.Errorf("get circuit: %w", err) // General failure
			}
			lastErr = errors.Join(lastErr, err)
			break
		}
		if slices.Contains(req.Avoid, circ) {
			break
		}

		torStream, err := stream.Begin(circ, target)
		if err == nil {
			resolvable = true
			s.opened(req, circ)
			return torStream, 0x00, nil
		}
		req.Avoid = append(req.Avoid, circ)
		lastErr = err
		switch reason, _ := endReason(err); reason {
		case endReasonResolveFailed:
			unresolved = append(unresolved, circ)
		case endReasonRefused:
			resolvable = true
		}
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
	case endReasonExitPolicy, endReasonHibernating, endReasonResourceLimit:
		s.refused(req, circ)
		return true
	case endReasonMisc, endReasonResolveFailed, endReasonTimeout, endReasonNoRoute:
		// This can be the exit's fault or the destination's: a name that does not
		// exist looks like a resolver that does not work. openStream blames the
		// exit if another one makes the connection.
		return true
	}
	return false // the destination's own answer, such as "connection refused"
}

// opened tells the assigner that a stream was opened on circ, after those in
// req.Avoid had failed. So that was not the destination's fault.
func (s *Server) opened(req circpool.Request, circ *circuit.Circuit) {
	if s.Assigner != nil {
		s.Assigner.Opened(circ)
	}
	for _, failed := range req.Avoid {
		s.refused(req, failed)
	}
}

// refused tells the assigner that the exit of circ is no good for the destination.
func (s *Server) refused(req circpool.Request, circ *circuit.Circuit) {
	if s.Assigner != nil {
		s.Assigner.Refused(req, circ)
	}
}

// endReason returns the reason from the RELAY_END message that made stream.Begin
// fail with err, if there was one.
func endReason(err error) (reason uint8, ok bool) {
	var end *stream.EndError
	if !errors.As(err, &end) {
		return 0, false
	}
	return end.Reason, true
}
