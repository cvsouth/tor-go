package socks

import (
	"errors"

	"github.com/cvsouth/tor-go/onion"
)

// Replies about onion services with client authorization. No standard has them: they are
// those of C Tor's option ExtendedErrors.
const (
	replyNeedsClientKey = 0xF4
	replyWrongClientKey = 0xF5
)

// onionReply returns the SOCKS reply for a connection to an onion service that failed.
func (s *Server) onionReply(err error) byte {
	reply := byte(replyNeedsClientKey)
	switch {
	case errors.Is(err, onion.ErrWrongClientKey):
		reply = replyWrongClientKey
	case !errors.Is(err, onion.ErrNeedsClientKey):
		return failureReply(err)
	}
	if !s.ExtendedErrors {
		return replyFailure // as C Tor answers without the option
	}
	return reply
}
