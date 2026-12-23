# Tor-Go

A complete Tor client implementation written in pure Go.

[![Test](https://github.com/cvsouth/tor-go/actions/workflows/test.yml/badge.svg)](https://github.com/cvsouth/tor-go/actions/workflows/test.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/cvsouth/tor-go/badge)](https://scorecard.dev/viewer/?uri=github.com/cvsouth/tor-go)

## Features

- Tor v3 client protocol (link handshake, circuit building, stream multiplexing)
- 3-hop onion-routed circuits with ntor key exchange
- v3 onion service client (.onion address resolution and connection)
- SOCKS5 proxy server for transparent traffic routing
- Directory authority consensus fetching with cryptographic signature validation
- Bandwidth-weighted relay selection (guard, middle, exit)
- Persistent entry guards, so that few relays ever see the client's address
- Minimal dependencies: `golang.org/x/crypto` and `filippo.io/edwards25519`

## Quick Start

```sh
go run github.com/cvsouth/tor-go/cmd/tor-client@latest
```

In another terminal:

```sh
curl https://check.torproject.org/api/ip
# {"IsTor":false,"IP":"..."}

curl --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip
# {"IsTor":true,"IP":"..."}
```

## Installation

```sh
go get github.com/cvsouth/tor-go
```

### Release binaries

Every [release](https://github.com/cvsouth/tor-go/releases/latest) has binaries for Linux, macOS and Windows. Download one together with its signature:

```sh
curl -fLO "https://github.com/cvsouth/tor-go/releases/latest/download/tor-client-linux-amd64{,.sigstore.json}"
```

Then check with [cosign](https://github.com/sigstore/cosign) that this repository's release workflow built it from the `main` branch:

```sh
cosign verify-blob tor-client-linux-amd64 \
  --bundle tor-client-linux-amd64.sigstore.json \
  --certificate-identity https://github.com/cvsouth/tor-go/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
# Verified OK
```

Or with the [GitHub CLI](https://cli.github.com), signed in to GitHub. It needs version 2.49 or newer, which some Linux distributions do not have yet:

```sh
gh attestation verify tor-client-linux-amd64 --repo cvsouth/tor-go \
  --signer-workflow cvsouth/tor-go/.github/workflows/release.yml --source-ref refs/heads/main
```

`checksums.txt` alone only shows that a download is complete, not where it comes from.

```sh
chmod +x tor-client-linux-amd64
./tor-client-linux-amd64 -version
```

## Documentation

See the [API reference on pkg.go.dev](https://pkg.go.dev/github.com/cvsouth/tor-go) and [`cmd/tor-client`](cmd/tor-client) for a complete working example.

## Security

To report a security vulnerability, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
