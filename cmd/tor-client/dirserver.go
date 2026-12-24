package main

import (
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"slices"
	"time"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/pathselect"
)

// maxDirCaches is how many directory caches are asked for a document before the
// client gives up or turns to the directory authorities.
const maxDirCaches = 3

// authorityPatience is how long the client waits for a directory authority to
// answer before it also tries the next one.
const authorityPatience = 3 * time.Second

// dirServer is a directory authority or a directory cache. What it sends is
// verified in the same way for both.
type dirServer struct {
	name string
	// connect opens a circuit to it that is ready for directory requests. The
	// caller must destroy the circuit and close the closer, which is its link.
	connect func() (*circuit.Circuit, io.Closer, error)
	// oneRequest is set if the server may refuse a second request on a circuit.
	oneRequest bool
	// authority is set if it is a directory authority.
	authority bool
	// bridge is set if it is a bridge of the user.
	bridge bool
}

// maxExpired returns how many of the servers have to send an expired consensus before the client
// stops asking others. Bridges can all be out of date but one, if they are cut off from the
// network, and the client may only reach directory caches through one of those.
func maxExpired(servers []dirServer) int {
	if slices.ContainsFunc(servers, func(s dirServer) bool { return s.bridge }) {
		return len(servers)
	}
	return maxExpiredAnswers
}

// errNotConnected means that there was no circuit to a directory.
var errNotConnected = errors.New("cannot connect")

// request runs f with a circuit to the server.
func (s dirServer) request(f func(*circuit.Circuit) error) error {
	circ, l, err := s.connect()
	if err != nil {
		return fmt.Errorf("%w: %w", errNotConnected, err)
	}
	defer disconnect(circ, l)
	return f(circ)
}

func disconnect(circ *circuit.Circuit, l io.Closer) {
	_ = circ.Destroy()
	_ = l.Close()
}

// inTurn yields the servers in order, for a loop that asks each until one gives it
// what it wants. The directory authorities, which come last, are yielded in the
// order in which they accept a circuit or fail to. Normally that is the first one,
// and no other is contacted. But one that is overloaded or blocked may not answer at
// all, so each time authorityPatience passes the next one is tried as well.
func inTurn(servers []dirServer) iter.Seq[dirServer] {
	return func(yield func(dirServer) bool) {
		for i, server := range servers {
			if server.authority {
				yieldConnected(servers[i:], yield)
				return
			}
			if !yield(server) {
				return
			}
		}
	}
}

// yieldConnected yields the servers as they get connected or fail to. The connect
// function of each returns that result. It closes the connections that are not used.
func yieldConnected(servers []dirServer, yield func(dirServer) bool) {
	results := make(chan dirServer)
	done := make(chan struct{})
	defer close(done)
	connect := func(server dirServer) {
		circ, l, err := server.connect()
		server.connect = func() (*circuit.Circuit, io.Closer, error) { return circ, l, err }
		select {
		case results <- server:
		case <-done:
			if err == nil {
				disconnect(circ, l)
			}
		}
	}

	connecting := 0
	var patience <-chan time.Time // nil if it is time to try the next server
	for connecting > 0 || len(servers) > 0 {
		if patience == nil && len(servers) > 0 {
			go connect(servers[0])
			servers = servers[1:]
			connecting++
			patience = time.After(authorityPatience)
		}
		select {
		case server := <-results:
			connecting--
			patience = nil
			if !yield(server) {
				return
			}
		case <-patience:
			patience = nil
		}
	}
}

// directoryAuthorities returns the directory authorities in random order, to be asked over
// a direct connection. Over IPv6 these are only the few that have an address for it.
func directoryAuthorities(overIPv6 bool, logger *slog.Logger) []dirServer {
	auths := shuffleAuthorities()
	if overIPv6 {
		auths = slices.DeleteFunc(auths, func(auth directory.DirAuthority) bool { return !auth.IPv6.IsValid() })
	}
	servers := make([]dirServer, len(auths))
	for i := range auths {
		auth := &auths[i]
		servers[i] = dirServer{name: "authority " + auth.Nickname, authority: true, connect: func() (*circuit.Circuit, io.Closer, error) {
			if overIPv6 {
				circ, l, err := directory.BootstrapCircuitIPv6(auth, logger)
				if err != nil {
					return nil, nil, fmt.Errorf("bootstrap circuit over IPv6: %w", err)
				}
				return circ, l, nil
			}
			relayInfo, err := directory.FetchAuthorityDescriptor(auth)
			if err != nil {
				return nil, nil, fmt.Errorf("fetch descriptor: %w", err)
			}
			circ, l, err := directory.BootstrapCircuit(auth, relayInfo, logger)
			if err != nil {
				return nil, nil, fmt.Errorf("bootstrap circuit: %w", err)
			}
			return circ, l, nil
		}}
	}
	return servers
}

// directoryCaches returns n random directory caches, to be asked over ordinary
// three-hop circuits. It returns none if the circuit builder has no consensus
// that circuits can be built from.
//
// The network currently has caches refuse any request after the first on a circuit
// that comes from another relay (DoSBeginDirLimitEnabled in the consensus).
func directoryCaches(cb *circuitBuilder, n int) []dirServer {
	consensus := cb.currentConsensus()
	if consensus == nil || !consensus.ReasonablyLive() {
		return nil
	}
	if _, err := pathselect.SelectDirCache(consensus); err != nil {
		cb.logger.Warn("cannot use directory caches", "error", err)
		return nil
	}
	var servers []dirServer
	for range n {
		servers = append(servers, dirServer{name: "cache", oneRequest: true, connect: func() (*circuit.Circuit, io.Closer, error) {
			built, _, err := cb.buildOrdinaryCircuit(buildFailures, func(consensus *directory.Consensus, guard *directory.Relay) (*directory.Relay, error) {
				return pathselect.SelectDirCache(consensus, guard)
			})
			if err != nil {
				return nil, nil, err
			}
			built.Circuit.StartReadLoop()
			return built.Circuit, built.LinkCloser, nil
		}})
	}
	return servers
}

// directoryCachesFor returns the directory caches to ask for the microdescriptors
// that the consensus lacks: n of them, and more if one request each is not enough.
func directoryCachesFor(cb *circuitBuilder, consensus *directory.Consensus, n int) []dirServer {
	return directoryCaches(cb, n+countMissingNtorKeys(consensus.Relays)/directory.MicrodescsPerRequest)
}

// consensusServers returns the servers to ask for a new consensus, in order. The
// authorities are few, so they are only asked if the client has no consensus or
// if the caches did not replace it before it expired.
func consensusServers(cb *circuitBuilder) []dirServer {
	servers := directoryCaches(cb, maxDirCaches)
	if current := cb.currentConsensus(); current == nil || directory.ValidateFreshness(current) != nil {
		servers = append(servers, cb.directServers()...)
	}
	return servers
}

// fetchDocuments fetches a consensus that is newer than the one held, if that is not
// nil. It returns it with the given key certs, which come from the cache, or with new
// ones if verify fails with those.
func fetchDocuments(
	server dirServer, held *directory.Consensus, keyCerts []directory.KeyCert,
	verify func(string, []directory.KeyCert) error,
) (*bootstrapData, error) {
	data := &bootstrapData{keyCerts: keyCerts}
	fetchCerts := func(circ *circuit.Circuit) (err error) {
		if data.keyCerts, err = directory.FetchKeyCerts(circ); err != nil {
			return fmt.Errorf("fetch key certs: %w", err)
		}
		fmt.Printf("  Fetched %d authority key certificates\n", len(data.keyCerts))
		return nil
	}

	needCerts := false
	err := server.request(func(circ *circuit.Circuit) (err error) {
		if data.consensusText, err = directory.FetchNewerConsensus(circ, held); err != nil {
			return fmt.Errorf("fetch consensus: %w", err)
		}
		fmt.Printf("  Fetched consensus from directory %s (%d bytes in full)\n", server.name, len(data.consensusText))
		needCerts = verify(data.consensusText, data.keyCerts) != nil
		if needCerts && !server.oneRequest {
			needCerts = false
			return fetchCerts(circ)
		}
		return nil
	})
	if err == nil && needCerts {
		err = server.request(fetchCerts)
	}
	if err != nil {
		return nil, err
	}
	return data, nil
}

// fetchMicrodescs fetches the microdescriptors that the relays lack, or as many
// of them as fit in one request if the server takes no more than that.
func fetchMicrodescs(server dirServer, relays []directory.Relay) error {
	if server.oneRequest {
		relays = upToMissing(relays, directory.MicrodescsPerRequest)
	}
	return server.request(func(circ *circuit.Circuit) error {
		return directory.UpdateRelaysWithMicrodescriptors(circ, relays)
	})
}

// upToMissing returns the relays up to the nth one without an ntor key.
func upToMissing(relays []directory.Relay, n int) []directory.Relay {
	for i := range relays {
		if !relays[i].HasNtorKey {
			n--
		}
		if n == 0 {
			return relays[:i+1]
		}
	}
	return relays
}
