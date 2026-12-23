package socks

import (
	"context"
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
	// retryWindow limits the time spent on attempts, not counting the wait for
	// circuits, after which no new one is started.
	retryWindow = 45 * time.Second
	// circuitWindow is for how long after the request it can wait for a circuit. C Tor
	// gives up after two minutes (SocksTimeout). So does the connection with the
	// application, and an attempt can take half a minute of that.
	circuitWindow = 85 * time.Second
	// otherExitWait is how long it waits for another circuit if an exit has already
	// said that it cannot make the connection. The next one may say the same.
	otherExitWait = 30 * time.Second
)

// Reasons in a RELAY_END message (tor-spec, "Closing streams").
const (
	endReasonMisc          = 1
	endReasonResolveFailed = 2
	endReasonRefused       = 3
	endReasonExitPolicy    = 4
	endReasonDone          = 6
	endReasonTimeout       = 7
	endReasonNoRoute       = 8
	endReasonHibernating   = 9
	endReasonResourceLimit = 11
	endReasonConnReset     = 12
)

var errAppGone = errors.New("the application has closed the connection")

// openStream opens a stream to target. If it fails, it also returns the SOCKS reply.
func (s *Server) openStream(ctx context.Context, req circpool.Request, target string) (*stream.Stream, byte, error) {
	var torStream *stream.Stream
	reply, err := s.tryCircuits(ctx, req, func(circ *circuit.Circuit) (err error) {
		torStream, err = stream.Begin(circ, target)
		return err
	})
	if err != nil {
		return nil, reply, fmt.Errorf("stream begin: %w", err)
	}
	return torStream, reply, nil
}

// tryCircuits calls ask with a circuit for req. If the circuit turns out not to be up to
// it, tryCircuits tries others, until ctx is done. It returns the SOCKS reply.
func (s *Server) tryCircuits(ctx context.Context, req circpool.Request, ask func(*circuit.Circuit) error) (byte, error) {
	start := time.Now()
	var asking time.Duration // time spent on attempts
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
	for len(req.Avoid) < maxAttempts {
		wait := circuitWait(start, asking, lastErr)
		if wait <= 0 {
			break
		}
		circ, err := s.getCircuit(ctx, req, wait)
		if ctx.Err() != nil {
			return replyFailure, errAppGone
		}
		if err != nil {
			if errors.Is(err, circpool.ErrNoExit) {
				return replyNotAllowed, err
			}
			if lastErr == nil {
				return replyFailure, fmt.Errorf("get circuit: %w", err)
			}
			lastErr = errors.Join(lastErr, err)
			break
		}
		if slices.Contains(req.Avoid, circ) {
			break
		}

		began := time.Now()
		err = ask(circ)
		asking += time.Since(began)
		if err == nil {
			resolvable = true
			s.opened(req, circ)
			return replySuccess, nil
		}
		req.Avoid = append(req.Avoid, circ)
		lastErr = err
		switch reason, _ := endReason(err); reason {
		case endReasonResolveFailed:
			unresolved = append(unresolved, circ)
		case endReasonRefused: // by the destination, so the exit has found it
			resolvable = true
		}
		if !s.shouldRetry(req, circ, err) {
			break
		}
	}
	return failureReply(lastErr), lastErr
}

// circuitWait returns how long to wait for the circuit of the next attempt, 0 or less if
// it is too late for one. lastErr is why the last attempt failed, if there was one.
func circuitWait(start time.Time, asking time.Duration, lastErr error) time.Duration {
	if asking >= retryWindow {
		return 0
	}
	wait := circuitWindow - time.Since(start)
	if _, answered := endReason(lastErr); answered {
		wait = min(wait, otherExitWait)
	}
	return wait
}

// failureReply returns the SOCKS reply for a stream that could not be opened. It is the
// one of C Tor for each reason that a relay can give.
func failureReply(err error) byte {
	reason, ok := endReason(err)
	if !ok {
		return replyHostUnreachable
	}
	switch reason {
	case endReasonResolveFailed, endReasonNoRoute:
		return replyHostUnreachable
	case endReasonRefused, endReasonDone, endReasonConnReset:
		return replyRefused
	case endReasonExitPolicy:
		return replyNotAllowed
	case endReasonTimeout:
		return replyExpired
	}
	return replyFailure
}

func (s *Server) getCircuit(ctx context.Context, req circpool.Request, wait time.Duration) (*circuit.Circuit, error) {
	if s.Assigner != nil {
		ctx, cancel := context.WithTimeout(ctx, wait)
		defer cancel()
		return s.Assigner.AssignContext(ctx, req)
	}
	if s.GetCirc == nil {
		return nil, errors.New("the server has neither an Assigner nor GetCirc")
	}
	return s.GetCirc(req.Host)
}

// shouldRetry decides whether a stream that could not be opened on circ should be
// tried on another circuit, and tells the assigner what is wrong with this one. C Tor
// tries again for the same reasons, except for a timeout.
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
