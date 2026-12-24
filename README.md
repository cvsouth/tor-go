# Tor-Go

A [Tor](https://www.torproject.org) client in pure Go, with just two dependencies. Run it as a proxy, or build it into your own program.

[![Test](https://github.com/cvsouth/tor-go/actions/workflows/test.yml/badge.svg)](https://github.com/cvsouth/tor-go/actions/workflows/test.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/cvsouth/tor-go/badge)](https://scorecard.dev/viewer/?uri=github.com/cvsouth/tor-go)
[![Go Reference](https://pkg.go.dev/badge/github.com/cvsouth/tor-go.svg)](https://pkg.go.dev/github.com/cvsouth/tor-go)

```sh
go run github.com/cvsouth/tor-go/cmd/tor-client@latest
```

In another terminal:

```sh
curl https://check.torproject.org/api/ip
# {"IsTor":false,"IP":"..."}

curl --proxy socks5h://127.0.0.1:9050 https://check.torproject.org/api/ip
# {"IsTor":true,"IP":"..."}
```

No Go? Download a [signed binary](docs/guide.md#install) for Linux, macOS or Windows.

## Features

- **[One proxy](docs/guide.md#proxy)** for SOCKS5, SOCKS4 and HTTP, at `127.0.0.1:9050`
- **[Onion services](docs/guide.md#private-onion-services)**, including private ones that need a key
- **[Separate circuits](docs/guide.md#isolation)** for separate usernames, as in `socks5h://alice:1@127.0.0.1:9050`
- **[Bridges](docs/guide.md#bridges)** with obfs4, snowflake or webtunnel, for networks that block Tor
- **[DNS](docs/guide.md#dns)** through Tor, for programs that cannot send names to a proxy
- **Entry guards** that last, so that few relays ever see your address, and vanguards to protect them

It does not host onion services or run a relay, and Tor itself carries no UDP. The [guide](docs/guide.md) has the details.

## Stay safe

- **Browse with [Tor Browser](https://www.torproject.org/download/).** Tor hides where a connection comes from, not what your browser says about you.
- **Write `socks5h`, not `socks5`.** Without the `h`, many programs look names up themselves, and your DNS server learns which sites you visit.
- **You stand out.** Few people use this client, and your Internet provider and the relays can tell it from Tor's own. A [bridge with a transport](docs/guide.md#bridges) hides it from your provider, but not from the relays.

## Use it as a library

Run `go get github.com/cvsouth/tor-go` and start from the [example](socks/example_test.go), a complete program that fetches a page through Tor. The packages are building blocks, and [some protections](docs/guide.md#packages) only exist if you put them together as it does.

---

Found a vulnerability? Please [report it privately](SECURITY.md). Licensed under [MIT](LICENSE).
