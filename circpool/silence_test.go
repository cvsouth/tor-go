package circpool

import (
	"bufio"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/cell"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/link"
)

// linkBuilder builds circuits on one link after another. No link delivers anything.
type linkBuilder struct {
	links []*link.Link
}

func (b *linkBuilder) Build() (*circuit.Circuit, io.Closer, error) {
	circ := newTestPoolCircuit()
	circ.Link = b.links[len(b.links)-1]
	return circ, io.NopCloser(nil), nil
}

func (b *linkBuilder) newLink(t *testing.T) {
	r, w := io.Pipe()
	t.Cleanup(func() { _ = w.Close() })
	l := link.NewTestLink(cell.NewReader(bufio.NewReader(r)), cell.NewWriter(io.Discard))
	l.Watch(nil)
	l.StartReadLoop()
	b.links = append(b.links, l)
}

// TestCircuitsOnSilentLinkAreReplaced checks that new streams do not go on circuits
// whose link has gone silent, whether these are in use or in stock, and that streams
// that are open stay.
func TestCircuitsOnSilentLinkAreReplaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		builder := &linkBuilder{}
		builder.newLink(t)
		a := testAssigner(t, builder, PoolConfig{Size: 3})
		defer a.pool.Close()
		hosts := []Request{{Host: "a.com"}, {Host: "b.com"}, {Host: "a.com", Isolation: "x"}}
		var old []*circuit.Circuit
		for _, req := range hosts {
			circ := assign(t, a, req)
			defer openStream(t, circ)()
			old = append(old, circ)
		}
		synctest.Wait() // for the pool to be full

		dead := builder.links[0]
		builder.newLink(t)
		dead.ExpectAnswer()
		<-dead.Silent()

		start := time.Now()
		for _, req := range append(hosts, Request{Host: "c.com"}, Request{Host: "b.com", Isolation: "y"}) {
			if circ := assign(t, a, req); circ.Link == dead {
				t.Errorf("%+v was given a circuit on the silent link", req)
			}
		}
		if took := time.Since(start); took > time.Second {
			t.Errorf("getting new circuits took %v", took)
		}
		time.Sleep(time.Second) // time for many sweeps
		for i, circ := range old {
			select {
			case <-circ.Done():
				t.Errorf("circuit %d was closed while it had a stream", i)
			default:
			}
		}
	})
}
