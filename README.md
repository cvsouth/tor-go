# Tor-Go

A [Tor](https://www.torproject.org) client in pure Go, with just two dependencies. Run it standalone, or build it into your own program.

[![Test](https://github.com/cvsouth/tor-go/actions/workflows/test.yml/badge.svg)](https://github.com/cvsouth/tor-go/actions/workflows/test.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/cvsouth/tor-go/badge)](https://scorecard.dev/viewer/?uri=github.com/cvsouth/tor-go)
[![Go Reference](https://pkg.go.dev/badge/github.com/cvsouth/tor-go.svg)](https://pkg.go.dev/github.com/cvsouth/tor-go)

## Standalone

Download the [latest release](https://github.com/cvsouth/tor-go/releases/latest) for Linux, macOS or Windows. For example:

```sh
curl -fLO https://github.com/cvsouth/tor-go/releases/latest/download/tor-client-linux-amd64
chmod +x tor-client-linux-amd64
./tor-client-linux-amd64
```

It is a SOCKS and HTTP proxy at `127.0.0.1:9050`. Point your programs at it:

```sh
curl --proxy socks5h://127.0.0.1:9050 https://check.torproject.org/api/ip
# {"IsTor":true,"IP":"..."}
```

The [guide](docs/guide.md#install) shows how to check its signature, or to install it with Go.

## Library

```sh
go get github.com/cvsouth/tor-go/socks
```

Give your program a Tor proxy of its own:

```go
pool := circpool.NewPool(builder, circpool.PoolConfig{})
proxy := &socks.Server{Assigner: circpool.NewAssigner(pool)}
go proxy.Serve(listener)

client := &http.Client{Transport: &http.Transport{
	Proxy: http.ProxyURL(&url.URL{Scheme: "socks5h", Host: listener.Addr().String()}),
}}
resp, err := client.Get("https://check.torproject.org/api/ip")
```

The [example](socks/example_test.go) is the complete program, with the `builder` that makes the circuits. Start from it: [some protections](docs/guide.md#library) only exist if the packages are put together that way.

---

The **[guide](docs/guide.md)** covers the rest: onion services, bridges, DNS and how to stay safe.

Found a vulnerability? Please [report it privately](SECURITY.md). Licensed under [MIT](LICENSE).
