package main

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/pathselect"
)

// maxDirCaches is how many directory caches are asked for a document before the
// client gives up or turns to the directory authorities.
const maxDirCaches = 3

// dirServer is a directory authority or a directory cache. What it sends is
// verified in the same way for both.
type dirServer struct {
	name string
	// connect opens a circuit to it that is ready for directory requests. The
	// caller must destroy the circuit and close the closer, which is its link.
	connect func() (*circuit.Circuit, io.Closer, error)
	// oneRequest is set if the server may refuse a second request on a circuit.
	oneRequest bool
}

// request makes the requests in turn, on as few circuits as the server allows,
// and stops at the first that fails.
func (s dirServer) request(requests ...func(*circuit.Circuit) error) error {
	for len(requests) > 0 {
		n := len(requests)
		if s.oneRequest {
			n = 1
		}
		if err := s.requestOnOneCircuit(requests[:n]); err != nil {
			return err
		}
		requests = requests[n:]
	}
	return nil
}

func (s dirServer) requestOnOneCircuit(requests []func(*circuit.Circuit) error) error {
	circ, l, err := s.connect()
	if err != nil {
		return err
	}
	defer func() { _ = circ.Destroy(); _ = l.Close() }()
	for _, request := range requests {
		if err := request(circ); err != nil {
			return err
		}
	}
	return nil
}

// directoryAuthorities returns all directory authorities in random order, to be
// asked over a direct connection.
func directoryAuthorities(logger *slog.Logger) []dirServer {
	auths := shuffleAuthorities()
	servers := make([]dirServer, len(auths))
	for i := range auths {
		auth := &auths[i]
		servers[i] = dirServer{name: "authority " + auth.Nickname, connect: func() (*circuit.Circuit, io.Closer, error) {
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
	if consensus == nil || !reasonablyLive(consensus) {
		return nil
	}
	var servers []dirServer
	for range n {
		relay, err := pathselect.SelectDirCache(consensus)
		if err != nil {
			cb.logger.Warn("cannot use directory caches", "error", err)
			return nil
		}
		servers = append(servers, dirServer{name: "cache " + relay.Nickname, oneRequest: true, connect: func() (*circuit.Circuit, io.Closer, error) {
			built, err := cb.BuildCircuit(relayInfoFromConsensus(relay))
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
		servers = append(servers, directoryAuthorities(cb.logger)...)
	}
	return servers
}

// fetchDocuments fetches a consensus and the key certs to verify it with.
func fetchDocuments(server dirServer) (*bootstrapData, error) {
	data := &bootstrapData{}
	err := server.request(func(circ *circuit.Circuit) (err error) {
		if data.consensusText, err = directory.FetchConsensus(circ); err != nil {
			return fmt.Errorf("fetch consensus: %w", err)
		}
		fmt.Printf("  Fetched consensus from directory %s (%d bytes)\n", server.name, len(data.consensusText))
		return nil
	}, func(circ *circuit.Circuit) (err error) {
		if data.keyCerts, err = directory.FetchKeyCerts(circ); err != nil {
			return fmt.Errorf("fetch key certs: %w", err)
		}
		fmt.Printf("  Fetched %d authority key certificates\n", len(data.keyCerts))
		return nil
	})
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
