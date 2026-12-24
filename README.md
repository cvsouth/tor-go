# Tor-Go

A complete Tor client implementation written in pure Go.

[![Test](https://github.com/cvsouth/tor-go/actions/workflows/test.yml/badge.svg)](https://github.com/cvsouth/tor-go/actions/workflows/test.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/cvsouth/tor-go/badge)](https://scorecard.dev/viewer/?uri=github.com/cvsouth/tor-go)

## Features

- Tor v3 client protocol (link handshake, circuit building, stream multiplexing)
- 3-hop onion-routed circuits with ntor key exchange
- v3 onion service client (.onion address resolution and connection), with client authorization
- Proxy server for applications that use SOCKS5, SOCKS4, SOCKS4a or an HTTP proxy, which can keep their connections apart from each other
- DNS server that looks names up through Tor, for applications that look them up themselves
- Directory authority consensus fetching with cryptographic signature validation
- Bandwidth-weighted relay selection (guard, middle, exit)
- Persistent entry guards, so that few relays ever see the client's address
- Bridges and pluggable transports such as obfs4, snowflake and webtunnel, for networks that block Tor
- Connections to the Tor network over IPv4, or over IPv6 where there is no IPv4
- A small, lasting set of relays next to the guard for onion services (vanguards-lite), so that a hostile service cannot easily find the guard
- Minimal dependencies: `golang.org/x/crypto` and `filippo.io/edwards25519`

## Quick Start

This needs Go 1.21 or newer, which downloads the version that the client is built with. Without Go, use a [release binary](#release-binaries).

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

### Release binaries

Every [release](https://github.com/cvsouth/tor-go/releases/latest) has binaries for Linux, macOS and Windows. Download one together with its signature:

```sh
curl -fLO "https://github.com/cvsouth/tor-go/releases/latest/download/tor-client-linux-amd64{,.sigstore.json}"
```

Then check with [cosign](https://github.com/sigstore/cosign) (2.4.2 or newer) that this repository's release workflow built it from the `main` branch:

```sh
cosign verify-blob tor-client-linux-amd64 \
  --bundle tor-client-linux-amd64.sigstore.json \
  --certificate-identity https://github.com/cvsouth/tor-go/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
# Verified OK
```

Or with the [GitHub CLI](https://cli.github.com), signed in to GitHub. It needs version 2.68 or newer, which some Linux distributions do not have yet:

```sh
gh attestation verify tor-client-linux-amd64 --repo cvsouth/tor-go \
  --signer-workflow cvsouth/tor-go/.github/workflows/release.yml --source-ref refs/heads/main
```

`checksums.txt` alone only shows that a download is complete, not where it comes from.

```sh
chmod +x tor-client-linux-amd64
./tor-client-linux-amd64 -version
```

## Using the proxy

The client accepts SOCKS5, SOCKS4 and SOCKS4a connections at `127.0.0.1:9050`, or at another loopback address with `-socks-addr`. The same address is also an HTTP proxy, which many command-line programs use if you set it like this:

```sh
export http_proxy=http://127.0.0.1:9050 https_proxy=http://127.0.0.1:9050
```

Everyone who uses the computer can connect to the proxy. Only applications that are set to use it go through Tor. Many of those that have no such setting work with `torsocks`.

- **Names:** Have the application send names to the proxy. With `curl --socks5`, curl looks them up itself, and your DNS server learns which sites you visit. `curl --socks5-hostname` does not do that. SOCKS4 can only carry addresses, and SOCKS4a also names. To an HTTP proxy, applications normally send names. If an address arrives with SOCKS that was not looked up through Tor, the client logs a warning.
- **Isolation:** Connections with different SOCKS usernames or passwords never share a circuit. Any values will do, for example `curl --proxy socks5h://alice:1@127.0.0.1:9050`. With SOCKS4, the user ID does the same, and with an HTTP proxy its username and password, as in `http://alice:1@127.0.0.1:9050`. Connections without them can share one, even those of different people, and then come from the same address. About 10 minutes after the first use of a circuit, new connections move to another one, usually with another exit, even with the same username and password. Connections that are open stay where they are. For onion services, the 10 minutes start again with each new connection.
- **IPv6:** If this computer has a route to the Internet over IPv4, the client connects to Tor only over that, even if the route blocks connections. Without one, it connects over IPv6. So a VPN that takes away the IPv4 route when it goes down has to block IPv6 as well. With bridges, it uses the address in the bridge line on any network, or leaves the connection to the program for the transport.
- **Files:** The entry guards and the list of relays are kept in `~/.daphne/tor-cache`. Do not delete `guards.json` without need: the more guards a client uses, the more likely one of them is hostile.
- **Debug log:** `-debug-log` writes one to a file. It names your guard and the other relays used, which can show which onion services you visited, so do not publish it.

Where memory is limited, as in a container, allow at least 96 MB. With 64 MB, set the environment variable `GOMEMLIMIT=48MiB`, or the client may be killed when it renews the list of relays.

Tor hides where a connection comes from, not what an application says about you. Your Internet provider, and anyone else who can see your connection to Tor, can tell that you use Tor. They can also tell this client from Tor's own, because its encrypted connections begin differently. So can the relays you use, because it does not speak the newest parts of the protocol. As few people use it, that makes you stand out more. A [bridge](#bridges) with a pluggable transport hides both from your provider, but not from the relays. For browsing the web, use [Tor Browser](https://www.torproject.org/download/).

### DNS

Tor has no UDP, but its exit relays look up names. With `-dns-addr 127.0.0.1:9053`, the client also answers DNS questions at this loopback address, like the `DNSPort` of C Tor:

```sh
dig @127.0.0.1 -p 9053 www.torproject.org
```

This is for applications that cannot send names to the proxy, and for the lookups of the whole computer. For those, use `-dns-addr 127.0.0.1:53`, which usually only root can, and make `127.0.0.1` the only DNS server that the computer uses. A second one would learn many names, and not only when something fails: programs ask it about everything that Tor cannot look up, such as mail servers. On Alpine Linux and other systems with musl, they ask all servers about every name.

- **Only the lookups go through Tor.** The connections that applications make afterwards do not, unless they use the proxy.
- **Send names to the proxy where you can.** Then each is looked up where the connection goes out. The names that arrive as DNS questions usually all go to the same exit relay for about 10 minutes, which sees them together. They never share a circuit with connections.
- **Exit relays only find addresses of names (A and AAAA) and names of addresses (PTR).** Other questions, such as those for mail servers, get the answer that they are not supported. A `.onion` name has no address, so the answer is that it does not exist. It is the same for names that only have a meaning in your own network, such as `printer.local`.

### Onion services with client authorization

Some onion services only let in visitors whose public key they have. To visit one, make a key pair for its address, if its owner does not give you a private key:

```sh
tor-client -onion-auth-dir ~/.daphne/onion-auth -onion-auth-key <address>.onion
# descriptor:x25519:...
```

This prints the public key and keeps the private key in the directory. While the command runs, other users of the computer can see the address in the list of processes, and your shell keeps it in its history. Send the public key to the owner of the service, who has to add it to the clients that the service lets in. For C Tor, it is the content of a file such as `authorized_clients/alice.auth` in the directory of the service.

If the owner gave you a private key instead, put it into a file in the directory. Its name has to end in `.auth_private`, and its content is one line, with the address without `.onion`:

```
<56 characters of the address>:descriptor:x25519:<52 characters of the key>
```

That is the format of C Tor, so a `ClientOnionAuthDir` can be used as it is. Nobody else may have access to the directory (`chmod 700`).

Then start the client with `-onion-auth-dir ~/.daphne/onion-auth`. It finds new files without a restart. If a key is missing or wrong, the log says so, but not for which service. With `-socks-extended-errors`, applications are told too, with the replies 0xF4 (missing) and 0xF5 (wrong) of C Tor's option `ExtendedErrors`.

The keys work for everyone who can connect to the proxy, whatever their SOCKS username. As with C Tor, a website that knows the address of a service can find out whether you are let in, by having your browser load something from there.

### Bridges

Where access to Tor is blocked, the client can connect through a bridge, which is a relay that is in no public list. A pluggable transport also disguises the connection, so that it does not look like one to Tor: obfs4 makes it look like random data, and webtunnel like a visit to an ordinary website. Snowflake goes through the browsers of volunteers and looks like a video call. It is slower, but there is no fixed address to block. You need two things:

- **Bridges:** Get obfs4 or webtunnel bridges from [bridges.torproject.org](https://bridges.torproject.org/options/en) or from [@GetBridgesBot](https://t.me/GetBridgesBot) on Telegram, or obfs4 bridges from Tor Browser (Settings → Connection). Copy the lines as they are: the address in one for webtunnel is only a placeholder. There are [other ways](https://support.torproject.org/tor-browser/circumvention/getting-bridges/) if these are blocked too. Those for snowflake are the same for everybody. They are in the file `pt_config.json`, next to the program. Snowflake needs IPv4 at present, because its servers have hardly any IPv6 addresses.
- **The program for the transport:** lyrebird can do obfs4, snowflake and webtunnel. It is part of the [Tor Expert Bundle](https://www.torproject.org/download/tor/) for Linux, macOS and Windows: the file `tor/pluggable_transports/lyrebird`, or `lyrebird.exe` on Windows. It is not `tor` in the folder above, which would connect without the bridges, so the client does not accept that. The older obfs4proxy, which Debian and Homebrew have, is enough for obfs4.

Put the bridges into a file, one on each line, and say which program is for which transport:

```
obfs4 192.0.2.1:443 4352E58420E68F5E40BADE7FADDFCC63A84E4D2B cert=... iat-mode=0
```

```sh
tor-client -bridge-file ~/.daphne/bridges.txt -transport obfs4,snowflake,webtunnel=/usr/bin/lyrebird
```

The client starts the program and connects to nothing but these bridges, from its first start on. It uses one of them, and turns to the next one only if that fails. If none works, it says so and keeps trying. Use both options at every start. Once the client has used bridges, it does not start without any, so that it never connects to Tor directly because you forgot them. When you no longer need bridges, start it once with `-no-bridges`.

- **What they hide:** With a transport it is hard to see that you use Tor, but not impossible. A bridge without a transport ("none" on the website) works without a program, but it only hides that from someone who compares addresses with the list of relays. The connection itself looks like one to Tor, and many networks that block Tor recognize it. Do not rely on such a bridge there.
- **What they do not hide:** The bridge knows your address, as a guard does. With snowflake, a volunteer sees it too, but not what you do. For everything after the bridge, nothing changes.
- **Other connections:** For obfs4, the program only connects to the bridge. For snowflake, it asks servers for volunteers and connects to those, and for webtunnel it connects to the website that the bridge is behind. It looks up their names with the DNS server of the computer, which must not be this client then (`-dns-addr`).
- **Keep them secret:** Whoever learns of a bridge can block it. The client does not log which ones you have. It remembers in `~/.daphne/tor-cache/bridges.json` which one worked, so do not publish that file either, nor what the programs keep in `pt_state`. `guards.json` stays as it is for when you no longer need bridges. A bridge can also be set with `-bridge '<line>'`, but then others who use the computer can see it.

### Not supported

- UDP, because Tor only carries TCP connections. So most calls and games do not work through the proxy, and web pages are loaded without HTTP/3. Lookups of names are [the exception](#dns)
- Hosting onion services, and running a relay

## Using the packages

```sh
go get github.com/cvsouth/tor-go/socks
```

The [example in package `socks`](socks/example_test.go) is a complete program that fetches a page through Tor. Start from it: the packages are building blocks, and some protections exist only if a program puts them together as the example does.

- **Entry guards** come from `pathselect.Guards`. `pathselect.SelectPath` draws a new guard for every circuit. Circuits for onion services also need `pathselect.Vanguards`. For networks without IPv4, set `Guards.OverIPv6`.
- **The identity of the guard** is checked by `link.Links`, `link.HandshakeWithRelay` and `link.HandshakeWithPinning`, but not by `link.Handshake`.
- **The consensus** has to be checked with `directory.ValidateSignatures` and `directory.ValidateFreshness`.
- **Isolation** comes from `circpool.Assigner`.

See the [API reference](https://pkg.go.dev/github.com/cvsouth/tor-go) for the rest, and [`cmd/tor-client`](cmd/tor-client) for a client that also renews the consensus and connects to onion services.

## Security

To report a security vulnerability, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
