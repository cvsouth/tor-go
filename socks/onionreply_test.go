package socks

import (
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/cvsouth/tor-go/circpool"
	"github.com/cvsouth/tor-go/onion"
)

func TestOnionReply(t *testing.T) {
	for _, tc := range []struct {
		err             error
		reply, extended byte
	}{
		{onion.ErrNeedsClientKey, 0x01, 0xF4},
		{onion.ErrWrongClientKey, 0x01, 0xF5},
		{errors.New("all introduction points failed"), 0x04, 0x04},
	} {
		for _, extended := range []bool{false, true} {
			proxy := startServer(t, newFakeNetwork(acceptAll), circpool.PoolConfig{Size: 1}, &Server{
				ExtendedErrors: extended,
				OnionDialer: func(circpool.Request) (io.ReadWriteCloser, error) {
					return nil, fmt.Errorf("resolve onion service: %w", tc.err)
				},
			})
			want := tc.reply
			if extended {
				want = tc.extended
			}
			if _, reply := connect(t, proxy, nil, "name.onion", 80); reply != want {
				t.Errorf("%v, extended errors %v: reply 0x%02x, want 0x%02x", tc.err, extended, reply, want)
			}
		}
	}
}
