package onion

import (
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circuit"
)

// An Arti service ends a stream with reason MISC after a normal close, so on an
// onion stream that is the end of the data, as DONE is. Anything else is an error.
// The exit and directory streams, where MISC is an error too, are tested in the
// stream package.
func TestOnionStreamEnd(t *testing.T) {
	end := func(reason ...byte) func(p *simPeer, id uint16) {
		return func(p *simPeer, id uint16) { p.send(circuit.RelayEnd, id, reason) }
	}
	for name, tc := range map[string]struct {
		finish   func(p *simPeer, id uint16)
		complete bool
	}{
		"DONE":      {end(6), true},
		"MISC":      {end(1), true},
		"CONNRESET": {end(12), false},
		"DESTROY": {func(p *simPeer, _ uint16) {
			select {
			case p.toClient <- cell.NewFixedCell(p.id, cell.CmdDestroy):
			case <-p.done:
			}
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			svc, network, consensus := simulate(t)
			const cells = 120
			var once sync.Once
			network.respond = func(p *simPeer, m simMessage) {
				once.Do(func() {
					for range cells {
						p.send(circuit.RelayData, m.streamID, make([]byte, 100))
					}
					tc.finish(p, m.streamID)
				})
			}
			conn, err := ConnectOnionService(svc.addr, 80, consensus, network, simLogger)
			if err != nil {
				t.Fatalf("ConnectOnionService: %v", err)
			}
			defer func() { _ = conn.Close() }()
			// Keep sending until the service has ended the stream. The error tells the
			// SOCKS proxy that it must still read, and not close, the stream.
			for err == nil {
				_, err = conn.Write([]byte("request"))
			}
			if !errors.Is(err, io.ErrClosedPipe) {
				t.Errorf("Write on the ended stream = %v, want io.ErrClosedPipe", err)
			}

			data, err := readAll(t, conn)
			if len(data) != cells*100 {
				t.Errorf("read %d bytes, want %d", len(data), cells*100)
			}
			if tc.complete && err != nil {
				t.Errorf("ReadAll: %v", err)
			}
			if !tc.complete && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("ReadAll = %v, want io.ErrUnexpectedEOF", err)
			}
			_, again := conn.Read(make([]byte, 1))
			if tc.complete != (again == io.EOF) || again == nil {
				t.Errorf("Read after the end = %v", again)
			}
		})
	}
}

// readAll is io.ReadAll, but fails the test if it blocks.
func readAll(t *testing.T, r io.Reader) ([]byte, error) {
	t.Helper()
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		data, err := io.ReadAll(r)
		done <- result{data, err}
	}()
	select {
	case r := <-done:
		return r.data, r.err
	case <-time.After(5 * time.Second):
		t.Fatal("Read is still blocked")
		return nil, nil
	}
}
