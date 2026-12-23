package socks_test

import (
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/cvsouth/tor-go/circpool"
	"github.com/cvsouth/tor-go/circuit"
	"github.com/cvsouth/tor-go/descriptor"
	"github.com/cvsouth/tor-go/directory"
	"github.com/cvsouth/tor-go/link"
	"github.com/cvsouth/tor-go/pathselect"
	"github.com/cvsouth/tor-go/socks"
)

// This program fetches a page through Tor, by way of a proxy of its own.
func Example() {
	// Keep this directory. With new entry guards at every start, the program would
	// soon use one that belongs to someone who wants to find its user.
	config, err := os.UserConfigDir()
	if err != nil {
		log.Fatal(err)
	}
	state := filepath.Join(config, "tor-example")

	// The consensus is valid for about three hours. A program that runs for longer
	// has to load a new one in time.
	consensus, err := loadConsensus(&directory.Cache{Dir: state})
	if err != nil {
		log.Fatal(err)
	}

	builder := &circuitBuilder{consensus: consensus}
	builder.guards.Dir = state
	// Otherwise a guard that keeps going silent would never count as failing.
	builder.links.OnSilent = func(relay link.Relay, opened time.Time) { builder.guards.Silent(relay.Identity, opened) }
	builder.links.SetParams(consensus.Params)
	pool := circpool.NewPool(builder, circpool.PoolConfig{})
	defer pool.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	proxy := &socks.Server{Assigner: circpool.NewAssigner(pool)}
	defer func() { _ = proxy.Close() }()
	go func() { _ = proxy.Serve(ln) }()

	// Connections with different usernames or passwords never share a circuit. So use
	// others for whatever nobody should be able to link to this.
	client := &http.Client{
		Timeout: 2 * time.Minute,
		Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{
			Scheme: "socks5h", // with h, the proxy resolves the names, and so an exit relay does
			User:   url.UserPassword("example", "first account"),
			Host:   ln.Addr().String(),
		})},
	}
	resp, err := client.Get("https://check.torproject.org/api/ip")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	page, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(page))
}

// loadConsensus returns the list of relays from the cache, or else from one of the
// directory authorities.
func loadConsensus(cache *directory.Cache) (*directory.Consensus, error) {
	text, _ := cache.LoadConsensus()
	certs, _ := cache.LoadKeyCerts()
	if consensus, err := checkConsensus(text, certs); err == nil {
		cache.LoadMicrodescriptors(consensus.Relays)
		if directory.PathFraction(consensus) >= consensus.MinPathFraction() {
			return consensus, nil
		}
	}

	authority := directory.DirAuthorities[rand.N(len(directory.DirAuthorities))]
	info, err := directory.FetchAuthorityDescriptor(&authority)
	if err != nil {
		return nil, err
	}
	circ, l, err := directory.BootstrapCircuit(&authority, info, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _, _ = circ.Destroy(), l.Close() }()

	if text, err = directory.FetchConsensus(circ); err != nil {
		return nil, err
	}
	if certs, err = directory.FetchKeyCerts(circ); err != nil {
		return nil, err
	}
	consensus, err := checkConsensus(text, certs)
	if err != nil {
		return nil, err
	}
	if err := directory.UpdateRelaysWithMicrodescriptors(circ, consensus.Relays); err != nil {
		return nil, err
	}
	if directory.PathFraction(consensus) < consensus.MinPathFraction() {
		return nil, errors.New("the authority left out too many relays")
	}
	return consensus, errors.Join(
		cache.SaveConsensus(text, consensus.FreshUntil, consensus.ValidUntil),
		cache.SaveKeyCerts(certs),
		cache.SaveMicrodescriptors(consensus.Relays),
	)
}

// checkConsensus parses a consensus if enough authorities have signed it and it is
// valid now. Without this, whoever supplies it chooses the relays.
func checkConsensus(text string, certs []directory.KeyCert) (*directory.Consensus, error) {
	if err := directory.ValidateSignatures(text, certs); err != nil {
		return nil, err
	}
	consensus, err := directory.ParseConsensus(text)
	if err != nil {
		return nil, err
	}
	return consensus, directory.ValidateFreshness(consensus)
}

// circuitBuilder builds the circuits for the pool. Guards keeps to the same few entry
// guards, and Links makes sure that the relay it reaches is the guard.
type circuitBuilder struct {
	consensus *directory.Consensus
	guards    pathselect.Guards
	links     link.Links
}

func (b *circuitBuilder) Build() (*circuit.Circuit, io.Closer, error) {
	guard, err := b.guards.Select(b.consensus, nil)
	if err != nil {
		return nil, nil, err
	}
	exit, err := pathselect.SelectExit(b.consensus, guard)
	if err != nil {
		return nil, nil, err
	}
	middle, err := pathselect.SelectMiddle(b.consensus, guard, exit)
	if err != nil {
		return nil, nil, err
	}

	circ, share, err := b.connect(guard)
	if err != nil {
		return nil, nil, err
	}
	closer := closerFunc(func() error {
		defer share.Release()
		return circ.Destroy()
	})
	if !b.guards.Succeeded(guard.Identity) {
		return nil, nil, errors.Join(errors.New("a better guard may work again"), closer.Close())
	}
	circ.ExtendByEd25519ID = b.consensus.ExtendByEd25519ID()
	circ.ExitAllowsIPv6 = exit.AllowsIPv6Port
	for _, relay := range []*directory.Relay{middle, exit} {
		if err := circ.Extend(relayInfo(relay), nil); err != nil {
			return nil, nil, errors.Join(err, closer.Close())
		}
	}
	circ.StartReadLoop()
	return circ, closer, nil
}

// connect creates a circuit to the guard, and reports it if the guard fails.
func (b *circuitBuilder) connect(guard *directory.Relay) (*circuit.Circuit, *link.Share, error) {
	began := time.Now()
	share, err := b.links.Get(link.Relay{
		Addr:      fmt.Sprintf("%s:%d", guard.Address, guard.ORPort),
		Identity:  guard.Identity,
		Ed25519ID: guard.Ed25519ID,
	}, nil)
	if err != nil {
		b.guards.Failed(guard.Identity, began)
		return nil, nil, err
	}
	circ, err := circuit.Create(share.Link, relayInfo(guard), nil)
	if err != nil {
		if share.CreateFailed() {
			b.guards.Failed(guard.Identity, began)
		}
		share.Release()
		return nil, nil, err
	}
	share.Created()
	return circ, share, nil
}

func relayInfo(relay *directory.Relay) *descriptor.RelayInfo {
	return &descriptor.RelayInfo{
		NodeID:       relay.Identity,
		NtorOnionKey: relay.NtorOnionKey,
		Address:      relay.Address,
		ORPort:       relay.ORPort,
		Ed25519ID:    relay.Ed25519ID,
	}
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }
