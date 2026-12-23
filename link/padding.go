package link

import (
	"io"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cvsouth/tor-go/cell"
)

// minPaddingVersion is the first version of the link protocol that has padding.
const minPaddingVersion = 5

// paddingParams are the parameters of the consensus for padding.
type paddingParams struct {
	low, high   time.Duration // Limits of the wait before a cell is sent; none is sent if both are 0
	beforeUsage bool          // Whether to begin before a circuit has been used
}

// newPaddingParams reads the parameters, with the defaults and limits of C Tor.
func newPaddingParams(consensus map[string]int64) *paddingParams {
	param := func(name string, value, least, most int64) int64 {
		if v, ok := consensus[name]; ok {
			value = v
		}
		return min(max(value, least), most)
	}
	low := param("nf_ito_low", 1500, 0, 60000)
	return &paddingParams{
		low:         time.Duration(low) * time.Millisecond,
		high:        time.Duration(param("nf_ito_high", 9500, low, 60000)) * time.Millisecond,
		beforeUsage: param("nf_pad_before_usage", 1, 0, 1) == 1,
	}
}

// wait returns a new random wait, or 0 if there is no padding.
func (p *paddingParams) wait() time.Duration {
	if p.high == p.low {
		return p.low
	}
	return p.low + max(rand.N(p.high-p.low), rand.N(p.high-p.low))
}

// padder sends a PADDING cell whenever a link has been idle for a random time. Internet
// providers keep records of connections, and begin a new record after a pause of 10
// seconds or more. Without pauses, a record covers up to half an hour and does not show
// when in that time the client was used. The relay does the same from its end. See
// https://spec.torproject.org/padding-spec/connection-level-padding.html
//
// This follows C Tor (channelpadding.c). Unlike in the specification, a cell that arrives
// starts the wait again too, not only one that is sent.
type padder struct {
	relay  io.Writer                      // Where all cells go; they pass through the padder
	params *atomic.Pointer[paddingParams] // Those of Links, if the link belongs to one

	writing atomic.Int32 // How many cells are being written or wait for that

	mu       sync.Mutex
	extended bool        // Whether a circuit on the link was extended
	used     bool        // Whether a RELAY cell arrived after that
	timer    *time.Timer // Sends the next PADDING; nil until there is a first wait
}

func newPadder(relay io.Writer) *padder {
	p := &padder{relay: relay, params: new(atomic.Pointer[paddingParams])}
	p.params.Store(newPaddingParams(nil))
	return p
}

// Write writes a cell. If that fails, the link is dead, and gets no more PADDING.
func (p *padder) Write(c []byte) (int, error) {
	p.writing.Add(1)
	n, err := p.relay.Write(c)
	p.writing.Add(-1)
	if err == nil {
		p.restart()
	}
	return n, err
}

// received notes that a cell has arrived.
func (p *padder) received(command uint8) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.used = p.used || p.extended && command == cell.CmdRelay
	p.mu.Unlock()
	p.restart()
}

// restart starts the wait again, if the link is to be padded.
func (p *padder) restart() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.extended {
		return
	}
	params := p.params.Load()
	var wait time.Duration
	if p.used || params.beforeUsage {
		wait = params.wait()
	}
	switch {
	case p.timer == nil && wait > 0:
		p.timer = time.AfterFunc(wait, p.pad)
	case wait > 0:
		p.timer.Reset(wait)
	case p.timer != nil:
		p.timer.Stop()
	}
}

// pad sends a PADDING cell, which also starts the next wait. If the connection is so slow
// that another cell is still waiting to be written, it does nothing: that cell will start
// the wait.
func (p *padder) pad() {
	if p.writing.Load() == 0 {
		_, _ = p.Write(cell.NewFixedCell(0, cell.CmdPadding))
	}
}

// StartPadding has the link padded from now on until it is closed. Call it when a circuit
// on the link is extended: links that only serve to ask the relay itself for directory
// documents are not padded.
func (l *Link) StartPadding() {
	p := l.padder
	if p == nil || l.Version < minPaddingVersion {
		return
	}
	p.mu.Lock()
	p.extended = true
	p.mu.Unlock()
	p.restart()
}

// SetParams gives the links the network parameters of the current consensus. They are for
// the padding that links send while they are idle. The defaults apply until then.
func (ls *Links) SetParams(consensus map[string]int64) {
	ls.padding.Store(newPaddingParams(consensus))
}
