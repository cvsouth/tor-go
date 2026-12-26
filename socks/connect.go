package socks

import (
	"context"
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
	// maxAttempts is how many circuits a connection is tried on if the attempts fail.
	// Those that get no answer do not count. As in C Tor, only time limits them, but
	// after this many circuits they begin again with the first.
	maxAttempts = 3
	// requestWindow is how long a request can take in all. C Tor gives up after two
	// minutes (SocksTimeout). So does the connection with the application, which still
	// has to get the reply.
	requestWindow = 115 * time.Second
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

// errNotAsked is in the refusal of an exit that was not even asked, as its policy is known.
var errNotAsked = errors.New("the exit does not allow it")

// openStream opens a stream to target. If it fails, it also returns the SOCKS reply.
func (s *Server) openStream(ctx context.Context, req circpool.Request, target string) (*stream.Stream, byte, error) {
	var torStream *stream.Stream
	reply, err := s.tryCircuits(ctx, req, func(ctx context.Context, circ *circuit.Circuit) (err error) {
		if strings.HasPrefix(req.Host, "[") && circ.ExitAllowsIPv6 != nil && !circ.ExitAllowsIPv6(req.Port) {
			// The pool chooses exits by their policy for IPv4. C Tor never asks one
			// that does not allow IPv6 for an IPv6 address.
			return fmt.Errorf("%w: %w", errNotAsked, &stream.EndError{Reason: endReasonExitPolicy})
		}
		torStream, err = stream.BeginContext(ctx, circ, target)
		return err
	})
	if err != nil {
		return nil, reply, fmt.Errorf("stream begin: %w", err)
	}
	return torStream, reply, nil
}

// tryCircuits calls ask with a circuit for req. If the circuit turns out not to be up to
// it, tryCircuits tries others, until ctx is done. It returns the SOCKS reply.
func (s *Server) tryCircuits(ctx context.Context, req circpool.Request, ask func(context.Context, *circuit.Circuit) error) (byte, error) {
	start := time.Now()
	unanswered := 0                       // attempts that got no answer
	var silent, failed []*circuit.Circuit // their circuits, and those of other attempts
	var lastErr error
	var unresolved []*circuit.Circuit // those whose exits could not resolve the name
	resolvable := false               // whether another exit could
	defer func() { s.unresolved(req, unresolved, resolvable) }()
	for len(failed) < maxAttempts {
		answerTime := s.answerTime(unanswered)
		wait := circuitWait(start, answerTime, lastErr)
		if wait <= 0 {
			break
		}
		req.Avoid = slices.Concat(failed, silent)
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

		begun := time.Now()
		err = askWithin(ctx, answerTime, circ, ask)
		s.noteAnswer(req, circ, begun, err)
		if err == nil {
			resolvable = true
			s.opened(req, circ, failed)
			return replySuccess, nil
		}
		if ctx.Err() != nil {
			return replyFailure, errAppGone
		}
		lastErr = err
		if errors.Is(err, context.DeadlineExceeded) {
			unanswered++
			if silent = append(silent, circ); len(silent) == maxAttempts {
				silent = nil
			}
			continue
		}
		failed = append(failed, circ)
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

// askWithin calls ask with a context that is done after the given time.
func askWithin(ctx context.Context, timeout time.Duration, circ *circuit.Circuit, ask func(context.Context, *circuit.Circuit) error) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return ask(ctx, circ)
}

// answerTime returns how long the next attempt waits for the exit's answer, after some
// that got none. These are the times of C Tor (compute_retry_timeout). An exit that has
// not answered by then is often one that will not.
func (s *Server) answerTime(unanswered int) time.Duration {
	switch {
	case s.Assigner == nil:
		return 30 * time.Second // GetCirc may have no other circuit to offer
	case unanswered < 2:
		return 10 * time.Second
	}
	return 15 * time.Second
}

// circuitWait returns how long to wait for the circuit of the next attempt, which can
// take answerTime, 0 or less if it is too late for one. lastErr is why the last attempt
// failed, if there was one.
func circuitWait(start time.Time, answerTime time.Duration, lastErr error) time.Duration {
	wait := requestWindow - answerTime - time.Since(start)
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

// noteAnswer tells the assigner whether the exit of circ has answered a request that was
// sent to it at the given time and ended with err.
func (s *Server) noteAnswer(req circpool.Request, circ *circuit.Circuit, begun time.Time, err error) {
	if s.Assigner == nil || errors.Is(err, errNotAsked) {
		return
	}
	_, ended := endReason(err)
	switch {
	case err == nil || ended:
		s.Assigner.Answered(req, circ, err == nil)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		s.Assigner.Unanswered(req, circ, begun)
	}
}

// opened tells the assigner that a stream was opened on circ, after others had failed. So
// that was not the destination's fault.
func (s *Server) opened(req circpool.Request, circ *circuit.Circuit, failed []*circuit.Circuit) {
	if s.Assigner != nil {
		s.Assigner.Opened(circ)
	}
	for _, other := range failed {
		s.refused(req, other)
	}
}

// unresolved tells the assigner that the exits of some circuits could not resolve the
// name of the destination, and whether another exit could.
func (s *Server) unresolved(req circpool.Request, circuits []*circuit.Circuit, resolvable bool) {
	if s.Assigner == nil {
		return
	}
	if req.Isolation == dnsIsolation {
		if !resolvable {
			return // Programs look up many names that do not work anywhere
		}
		resolvable = false // so that the name is not refused, see there
	}
	for _, circ := range circuits {
		s.Assigner.Unresolved(req, circ, resolvable)
	}
}

// refused tells the assigner that the exit of circ is no good for the destination. For names
// to look up, it does not: they are tried on the same three circuits again. Otherwise a web
// page could have more and more added, with names that every exit fails to find at first.
func (s *Server) refused(req circpool.Request, circ *circuit.Circuit) {
	if s.Assigner != nil && req.Isolation != dnsIsolation {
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
