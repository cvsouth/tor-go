package directory

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1"
	"encoding/binary"
	"hash"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/link"
)

// fakeDirectory is the relay end of a one-hop circuit. It answers each directory
// request by calling serve, which writes the raw HTTP response to w.
type fakeDirectory struct {
	serve    func(path string, w io.Writer)
	toClient chan cell.Cell
	done     chan struct{}
	serving  sync.WaitGroup

	kf      cipher.Stream     // only used by Write, which the circuit calls one at a time
	partial map[uint16]string // incomplete requests by stream ID, likewise

	connected map[uint16]chan struct{} // closed when the stream's RELAY_CONNECTED is sent, likewise

	sendMu sync.Mutex // guards kb and db, and keeps cells in order
	kb     cipher.Stream
	db     hash.Hash

	requestsMu sync.Mutex
	requests   []string // the paths asked for so far
	headers    []string // the lines after the first of each request, likewise
}

// newFakeDirectory returns a circuit to a fake directory. It works inside a
// synctest bubble.
func newFakeDirectory(t *testing.T, serve func(path string, w io.Writer)) (*circuit.Circuit, *fakeDirectory) {
	t.Helper()
	// Both directions can use the same key: nothing here is secret.
	ctr := func() cipher.Stream {
		block, err := aes.NewCipher(make([]byte, 16))
		if err != nil {
			t.Fatal(err)
		}
		return cipher.NewCTR(block, make([]byte, aes.BlockSize))
	}
	d := &fakeDirectory{
		serve:    serve,
		toClient: make(chan cell.Cell),
		done:     make(chan struct{}),
		partial:  make(map[uint16]string),
		kf:       ctr(),
		kb:       ctr(),
		db:       sha1.New(),

		connected: make(map[uint16]chan struct{}),
	}
	circ := circuit.NewTestCircuit(0x80000001, d)
	circ.Link = &link.Link{Writer: cell.NewWriter(d)}
	circ.AddHop(circuit.NewHop(ctr(), ctr(), sha1.New(), sha1.New()))
	circ.StartReadLoop()
	t.Cleanup(func() {
		close(d.done)
		d.serving.Wait() // a synctest bubble may not end before its goroutines
	})
	return circ, d
}

// ReadCell gives the client its next cell.
func (d *fakeDirectory) ReadCell() (cell.Cell, error) {
	select {
	case c := <-d.toClient:
		return c, nil
	case <-d.done:
		return nil, io.EOF
	}
}

// Write receives cells from the client.
func (d *fakeDirectory) Write(b []byte) (int, error) {
	for c := range slices.Chunk(bytes.Clone(b), cell.FixedCellLen) {
		d.receive(c)
	}
	return len(b), nil
}

func (d *fakeDirectory) receive(c cell.Cell) {
	if c.Command() != cell.CmdRelay {
		return
	}
	p := c.Payload()
	d.kf.XORKeyStream(p, p)
	streamID := binary.BigEndian.Uint16(p[3:])
	data := string(p[11 : 11+binary.BigEndian.Uint16(p[9:])])
	switch p[0] {
	case circuit.RelayBeginDir:
		connected := make(chan struct{})
		d.connected[streamID] = connected
		go func() {
			defer close(connected)
			d.send(circuit.RelayConnected, streamID, nil)
		}()
	case circuit.RelayData:
		d.partial[streamID] += data
		request, complete := strings.CutSuffix(d.partial[streamID], "\r\n\r\n")
		if !complete {
			break
		}
		path := strings.Fields(request)[1]
		_, headers, _ := strings.Cut(request, "\r\n")
		d.requestsMu.Lock()
		d.requests = append(d.requests, path)
		d.headers = append(d.headers, headers)
		d.requestsMu.Unlock()
		connected := d.connected[streamID]
		d.serving.Go(func() {
			<-connected // The request may have come before that
			d.serve(path, &fakeDirectoryStream{d, streamID})
			d.send(circuit.RelayEnd, streamID, []byte{6}) // REASON_DONE
		})
	}
}

func (d *fakeDirectory) send(cmd uint8, streamID uint16, data []byte) {
	d.sendMu.Lock()
	defer d.sendMu.Unlock()
	c := cell.NewFixedCell(0x80000001, cell.CmdRelay)
	p := c.Payload()
	p[0] = cmd
	binary.BigEndian.PutUint16(p[3:], streamID)
	binary.BigEndian.PutUint16(p[9:], uint16(len(data)))
	copy(p[11:], data)
	d.db.Write(p)
	copy(p[5:9], d.db.Sum(nil))
	d.kb.XORKeyStream(p, p)
	select {
	case d.toClient <- c:
	case <-d.done:
	}
}

// requested returns the paths asked for so far.
func (d *fakeDirectory) requested() []string {
	d.requestsMu.Lock()
	defer d.requestsMu.Unlock()
	return slices.Clone(d.requests)
}

type fakeDirectoryStream struct {
	d  *fakeDirectory
	id uint16
}

func (s *fakeDirectoryStream) Write(b []byte) (int, error) {
	for rest := b; len(rest) > 0; {
		n := min(len(rest), circuit.MaxRelayDataLen)
		s.d.send(circuit.RelayData, s.id, rest[:n])
		rest = rest[n:]
	}
	return len(b), nil
}
