package socks

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cvsouth/tor-go/circpool"
	"github.com/cvsouth/tor-go/circuit"
)

// portNetwork is a network where circuits for any port can be built, and their exits only
// allow that one and those for the web.
type portNetwork struct {
	*fakeNetwork
	forPort map[int]bool // whether the circuit of an exit was built for another port than the web's
}

func (n portNetwork) HasExit(uint16) bool { return true }

func (n portNetwork) BuildExit(port uint16) (*circuit.Circuit, io.Closer, func(uint16) bool, error) {
	time.Sleep(time.Second)
	circ, conn, err := n.Build()
	n.mu.Lock()
	defer n.mu.Unlock()
	n.forPort[int(circ.ID&^0x80000000)] = port != 0
	return circ, conn, func(p uint16) bool { return p == port || p == 80 || p == 443 }, err
}

// steeringPage is a web page that wants an exit of its choice to get what others look up and
// connect to. So it has circuits replaced all the time, until there is one with that exit. It
// uses names and hosts of its own for that, which not all exits get an answer from, or ports
// that hardly any other exit allows.
type steeringPage struct {
	way   string
	asked map[string]int // how often, by host
}

// request returns the host and port of the page's request number i.
func (p *steeringPage) request(i int) (host string, port uint16) {
	switch p.way {
	case "one name that fails every other time":
		return "same.page.example", 443
	case "ports", "ports, given up":
		return "same.page.example", uint16(1024 + i)
	}
	return fmt.Sprintf("host%d.page.example", i), 443
}

// connect is what an exit does with a connection to target: the first one that is asked for
// a host of the page gets no address or no answer, the second one does, and so on.
func (p *steeringPage) connect(_ int, target string) int {
	host, _, _ := strings.Cut(target, ":")
	if !strings.HasSuffix(host, ".page.example") || strings.HasPrefix(p.way, "ports") {
		return 0
	}
	p.asked[host]++
	switch {
	case p.asked[host]%2 == 0:
		return 0
	case p.way == "hosts without an answer":
		return noAnswer
	}
	return endReasonResolveFailed
}

func (p *steeringPage) resolve(exit int, name string) []byte {
	switch p.connect(exit, name) {
	case 0:
		return resolved("192.0.2.1")
	case noAnswer:
		return nil
	}
	return resolverFails
}

// request looks up a host if isolation is the one for that, or else connects to it. It gives
// up after the given time.
func request(s *Server, isolation, host string, port uint16, patience time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	if isolation == dnsIsolation {
		_, _ = s.ask(ctx, lookup{name: host})
		return
	}
	req := circpool.Request{Host: host, Port: port, Isolation: isolation}
	if st, _, err := s.openStream(ctx, req, fmt.Sprintf("%s:%d", host, port)); err == nil {
		_ = st.Close()
	}
}

// TestPageCannotChooseTheExit checks how many exits get something of others while such a page
// is open, and which.
func TestPageCannotChooseTheExit(t *testing.T) {
	type isolations struct{ page, others string }
	same := []isolations{{dnsIsolation, dnsIsolation}, {"", ""}, {"alice", "alice"}}
	for _, tt := range []struct {
		way        string
		isolations []isolations
	}{
		{"none", same},
		{"names that fail at first", same},
		{"one name that fails every other time", same},
		{"hosts without an answer", same},
		{"ports", same[1:]},
		{"ports, given up", append(same[1:], isolations{"alice", "bob"}, isolations{"alice", ""}, isolations{"alice", dnsIsolation})},
	} {
		for _, iso := range tt.isolations {
			t.Run(fmt.Sprintf("%s, isolation %q, others %q", tt.way, iso.page, iso.others), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) { testSteering(t, tt.way, iso.page, iso.others) })
			})
		}
	}
}

func testSteering(t *testing.T, way, isolation, others string) {
	const length = time.Hour
	patience := lookupWindow
	if way == "ports, given up" {
		patience = time.Second / 2 // before the circuit is built
	}
	p := &steeringPage{way: way, asked: make(map[string]int)}
	n := portNetwork{newFakeNetwork(p.connect), make(map[int]bool)}
	n.resolve, n.ended = p.resolve, make(chan struct{}, 1<<16)
	s := newServer(t, n, io.Discard)

	start := time.Now()
	var page sync.WaitGroup
	page.Go(func() {
		for i := 0; way != "none" && time.Since(start) < length; i++ {
			host, port := p.request(i)
			request(s, isolation, host, port, patience)
			time.Sleep(time.Second)
		}
	})
	exits := make(map[int]bool) // that got something of others
	for i := 0; time.Since(start) < length; i++ {
		time.Sleep(20 * time.Second)
		host := fmt.Sprintf("host%d.example", i)
		request(s, others, host, 443, lookupWindow)
		n.mu.Lock()
		for _, b := range n.begins {
			if strings.HasPrefix(b.target, host) {
				exits[b.exit] = true
			}
		}
		n.begins = nil
		n.mu.Unlock()
	}
	page.Wait()

	// Without a page, the circuit is replaced every 10 minutes, so there are up to 7. The page
	// can have one more replaced in that time.
	if len(exits) < 6 || len(exits) > 14 {
		t.Errorf("%d exits got something of others in %v, want 6 to 14", len(exits), length)
	}
	n.mu.Lock() // The pool may still build one
	defer n.mu.Unlock()
	for exit := range exits {
		if n.forPort[exit] {
			t.Errorf("exit %d got something of others, but was chosen for a port of the page", exit)
		}
	}
	// There is a budget for more circuits. Lookups must not use up that of connections.
	limit := 200
	if isolation == dnsIsolation {
		limit = 50
	}
	if n.built > limit {
		t.Errorf("%d circuits were built in %v, want at most %d", n.built, length, limit)
	}
}

// TestLookupsWorkWhileBrokenExitsStay checks that names are looked up although the circuit
// that takes the place of one that was given up has an exit without a working resolver too,
// so that it stays for a while.
func TestLookupsWorkWhileBrokenExitsStay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNetwork(acceptAll)
		var broken []int           // the first that is asked, and the one that takes its place
		asked := make(map[int]int) // how often, by exit
		n.resolve = func(exit int, _ string) []byte {
			asked[exit]++
			givenUp := len(broken) == 1 && asked[broken[0]] == 3
			if asked[exit] == 1 && (len(broken) == 0 || givenUp) {
				broken = append(broken, exit)
			}
			if slices.Contains(broken, exit) {
				return resolverFails
			}
			return resolved("192.0.2.1")
		}
		s := newServer(t, n, io.Discard)
		const names = 20
		for i := range names {
			if r, err := s.ask(t.Context(), lookup{name: fmt.Sprintf("host%d.example", i)}); err != nil || r.code != codeSuccess {
				t.Errorf("name %d: code %d, %v", i, r.code, err)
			}
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		if len(broken) != 2 {
			t.Fatal("no circuit took the place of the first one")
		}
		if first, second := asked[broken[0]], asked[broken[1]]; first != 3 || second != names-3 {
			t.Errorf("the broken exits were asked %d and %d times, want 3 and %d", first, second, names-3)
		}
	})
}

// TestNamesThatNoExitFindsKeepTheCircuit checks that lookups which fail at every exit do not
// have a circuit replaced. That would have to wait if the next exit is broken.
func TestNamesThatNoExitFindsKeepTheCircuit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeNetwork(acceptAll)
		n.resolve = func(_ int, name string) []byte {
			if strings.HasPrefix(name, "missing") {
				return resolverFails
			}
			return resolved("192.0.2.1")
		}
		s := newServer(t, n, io.Discard)
		ask := func(name string) (exit int) {
			_, _ = s.ask(t.Context(), lookup{name: name})
			return n.exits(name)[0]
		}
		first := ask("a.example")
		for i := range 10 {
			ask(fmt.Sprintf("missing%d.example", i))
		}
		if exit := ask("b.example"); exit != first {
			t.Errorf("exit %d was asked, want %d as before", exit, first)
		}
	})
}
