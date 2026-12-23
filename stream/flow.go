package stream

import (
	"fmt"

	"github.com/cvsouth/tor-go/circuit"
)

const (
	// Stream-level SENDME every 50 DATA cells received
	streamSendMeWindow = 50
	// Initial stream window
	initStreamWindow = 500
)

// handleDataReceived tracks flow control for received DATA cells.
// Call this for each RELAY_DATA cell that Read takes from the queue.
// Only handles stream-level SENDME - circuit-level SENDME is handled by the circuit read loop.
// The digest parameter is the backward digest snapshot from the RelayCell.
func (s *Stream) handleDataReceived(digest []byte) error {
	s.streamDataReceived++

	// Stream-level SENDME every 50 DATA cells, unless the relay has already sent
	// everything it is going to send and we are reading what is left in the queue.
	if s.streamDataReceived >= streamSendMeWindow && s.ended() == nil {
		payload, err := circuit.SendMeV1(digest)
		if err != nil {
			return fmt.Errorf("stream SENDME digest: %w", err)
		}
		if err := s.Circuit.SendRelay(circuit.RelaySendMe, s.ID, payload); err != nil && s.ended() == nil {
			return fmt.Errorf("send stream SENDME: %w", err)
		}
		s.streamDataReceived = 0
	}

	return nil
}

// handleSendMe grows the send window when the relay acknowledges DATA. It runs in the
// circuit's read loop, so that a Write does not depend on somebody calling Read.
func (s *Stream) handleSendMe() error {
	s.windowMu.Lock()
	defer s.windowMu.Unlock()
	if s.streamWindow+streamSendMeWindow > initStreamWindow {
		return fmt.Errorf("SENDME for DATA that was not sent (window would be %d)", s.streamWindow+streamSendMeWindow)
	}
	s.streamWindow += streamSendMeWindow
	// Signal any writer waiting on stream window (non-blocking)
	select {
	case s.streamWindowSignal <- struct{}{}:
	default:
	}
	return nil
}
