# Guide

`tor-client -help` lists all options. Hosting onion services and running a relay are not supported.

## Stay safe

- **Browse with [Tor Browser](https://www.torproject.org/download/).** Tor hides where a connection comes from, not what an application says about you.
- **Write `socks5h`, not `socks5`.** Without the `h`, many programs look [names](#names) up themselves, and your DNS server learns which sites you visit.
- **You stand out.** Your Internet provider, and anyone else who can see your connection to Tor, can tell that you use Tor. They can also tell this client from Tor's own, because its encrypted connections begin differently. So can the relays you use and the onion services you visit, because it does not speak the newest parts of the protocol. As few people use it, that makes you stand out more. A [bridge](#bridges) with a transport hides both from your provider, but not from the relays.

## Install

Download a [release](https://github.com/cvsouth/tor-go/releases/latest) for Linux, macOS or Windows, together with its signature:

```sh
curl -fLO "https://github.com/cvsouth/tor-go/releases/latest/download/tor-client-linux-amd64{,.sigstore.json}"
chmod +x tor-client-linux-amd64
```

Then check with [cosign](https://github.com/sigstore/cosign) (2.4.2 or newer) that this repository's release workflow built it from the `main` branch:

```sh
cosign verify-blob tor-client-linux-amd64 \
  --bundle tor-client-linux-amd64.sigstore.json \
  --certificate-identity https://github.com/cvsouth/tor-go/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
# Verified OK
```

The [GitHub CLI](https://cli.github.com) can do that too, from version 2.68 on and signed in to GitHub:

```sh
gh attestation verify tor-client-linux-amd64 --repo cvsouth/tor-go \
  --signer-workflow cvsouth/tor-go/.github/workflows/release.yml --source-ref refs/heads/main
```

`checksums.txt` alone only shows that a download is complete, not where it comes from.

Or build it yourself, with Go 1.21 or newer, which downloads the version that the client is built with:

```sh
go install github.com/cvsouth/tor-go/cmd/tor-client@latest
```

## Proxy

The client accepts SOCKS5, SOCKS4, SOCKS4a and HTTP proxy connections at `127.0.0.1:9050`, or at another loopback address with `-socks-addr`. Only applications that are set to use it go through Tor. For many command-line programs, this is enough:

```sh
export http_proxy=http://127.0.0.1:9050 https_proxy=http://127.0.0.1:9050
```

Many applications without such a setting work with `torsocks`. Tor only carries TCP, so most calls and games do not work, and web pages are loaded without HTTP/3.

Everyone who uses the computer can connect to the proxy.

### Names

Have applications send names to the proxy. If they look them up themselves, your DNS server learns which sites you visit.

They send names with `socks5h://`, `curl --socks5-hostname` and SOCKS4a, and normally to an HTTP proxy. They do not with `curl --socks5` and SOCKS4, and often not with `socks5://`. If an address arrives with SOCKS that was not looked up through Tor, the client logs a warning.

### Isolation

Connections with different usernames or passwords never share a circuit. Any values will do:

```sh
curl --proxy socks5h://alice:1@127.0.0.1:9050 https://check.torproject.org/api/ip
curl --proxy http://bob:1@127.0.0.1:9050 https://check.torproject.org/api/ip
```

With SOCKS4, the user ID does the same. Connections without any of these can share a circuit, even those of different people, and then come from the same address.

About 10 minutes after the first use of a circuit, new connections move to another one, usually with another exit, even with the same username. Open connections stay where they are. For onion services, the 10 minutes start again with each new connection.

## DNS

With `-dns-addr 127.0.0.1:9053`, the client also answers DNS questions at this loopback address, like the `DNSPort` of C Tor:

```sh
dig @127.0.0.1 -p 9053 www.torproject.org
```

**Only the lookups go through Tor**, not the connections that applications make afterwards. So this is for applications that cannot send names to the proxy, and for the lookups of the whole computer.

For the whole computer, use `-dns-addr 127.0.0.1:53`, which usually only root can, and make `127.0.0.1` its **only** DNS server. A second one would learn many names, and not only when something fails: programs ask it about everything that Tor cannot look up, such as mail servers. On Alpine Linux and other systems with musl, they ask all servers about every name.

- **What it finds:** addresses of names (A and AAAA) and names of addresses (PTR), because exit relays look up nothing else. The answer to other questions, such as those for mail servers, is that they are not supported. For `.onion` names, and those that only have a meaning in your own network, such as `printer.local`, it is that they do not exist.
- **Who learns the names:** usually one exit relay, which sees all lookups of about 10 minutes together. They never share a circuit with connections. A name that is sent to the proxy is looked up where its connection goes out.

## Private onion services

Some onion services only let in visitors whose public key they have ("client authorization"). Make a key pair for the address of the service:

```sh
tor-client -onion-auth-dir ~/.daphne/onion-auth -onion-auth-key <address>.onion
# descriptor:x25519:...
```

This keeps the private key in the directory and prints the public one. Send that to the owner of the service, who has to let it in. For C Tor, it is the content of a file such as `authorized_clients/alice.auth` in the directory of the service.

Then start the client with the directory. It finds new keys without a restart.

```sh
tor-client -onion-auth-dir ~/.daphne/onion-auth
```

- **If the owner gives you a private key:** Put it into a file in the directory, with a name that ends in `.auth_private`. The content is one line, with the address without `.onion`: `<56 characters of the address>:descriptor:x25519:<52 characters of the key>`. That is the format of C Tor, so a `ClientOnionAuthDir` can be used as it is.
- **Keep it private:** Nobody else may have access to the directory (`chmod 700`). While `-onion-auth-key` runs, other users of the computer can see the address in the list of processes, and your shell keeps it in its history.
- **If a key is missing or wrong:** The log says so, but not for which service. With `-socks-extended-errors`, applications are told too, with the replies 0xF4 (missing) and 0xF5 (wrong) of C Tor's option `ExtendedErrors`.
- **Who can use the keys:** Everyone who can connect to the proxy, whatever their username. As with C Tor, a website that knows the address of a service can find out whether you are let in, by having your browser load something from there.

## Bridges

Where Tor is blocked, the client can connect through a bridge, which is a relay that is in no public list. A pluggable transport also disguises the connection:

| Transport | Looks like |
|---|---|
| obfs4 | random data |
| webtunnel | a visit to an ordinary website |
| snowflake | a video call. It goes through the browsers of volunteers, so it is slower, but there is no fixed address to block. At present it needs IPv4. |

1. **Get bridges** from [bridges.torproject.org](https://bridges.torproject.org/options/en) or from [@GetBridgesBot](https://t.me/GetBridgesBot) on Telegram, or those for obfs4 from Tor Browser (Settings → Connection). There are [other ways](https://support.torproject.org/tor-browser/circumvention/getting-bridges/) if these are blocked too. The bridges for snowflake are the same for everybody, and come with the program in step 2, in the file `pt_config.json`.
2. **Get the program for the transport.** `lyrebird` can do all three. It is part of the [Tor Expert Bundle](https://www.torproject.org/download/tor/): `tor/pluggable_transports/lyrebird`, or `lyrebird.exe` on Windows. The program `tor` in the folder above would connect without the bridges, so the client does not accept it. For obfs4, the older `obfs4proxy` of Debian and Homebrew is enough.
3. **Put the bridges into a file**, one on each line. Copy the lines as they are: the address in one for webtunnel is only a placeholder.

   ```
   obfs4 192.0.2.1:443 4352E58420E68F5E40BADE7FADDFCC63A84E4D2B cert=... iat-mode=0
   ```

4. **Start the client with both**, now and every time:

   ```sh
   tor-client -bridge-file ~/.daphne/bridges.txt -transport obfs4,snowflake,webtunnel=/usr/bin/lyrebird
   ```

From its first start on, the client connects to nothing but these bridges. It uses one of them, and turns to the next one only if that fails. If none works, it says so and keeps trying.

Once it has used bridges, it does not start without any, so that it never connects to Tor directly because you forgot them. When you no longer need bridges, start it once with `-no-bridges`.

- **What a bridge hides:** With a transport, it is hard to see that you use Tor, but not impossible. Without one ("none" on the website), its address does not give that away, but the connection still looks like one to Tor. Many networks that block Tor recognize it.
- **What it does not hide:** The bridge knows your address, as a guard does. With snowflake, a volunteer sees it too, but not what you do. For everything after the bridge, nothing changes.
- **What the program connects to:** For obfs4, only the bridge. For webtunnel, the website that the bridge is behind. For snowflake, servers that find volunteers, and the volunteers. It looks up names with the DNS server of the computer, which must not be this client then (`-dns-addr`).
- **Keep bridges secret:** Whoever learns of one can block it. The client does not log which ones you have, but do not publish `bridges.json` and `pt_state` in `~/.daphne/tor-cache`. A bridge can also be set with `-bridge '<line>'`, but then others who use the computer can see it.

## IPv6 and VPNs

If the computer has a route to the Internet over IPv4, the client connects to Tor only over that, even if the route blocks connections. Without one, it connects over IPv6. **So if a VPN is to stop all connections when it goes down, it has to block IPv6 as well.**

With bridges, the client uses the address in the bridge line on any network, or leaves the connection to the program for the transport.

## Files and memory

The client keeps its files in `~/.daphne/tor-cache`.

- **`guards.json`** has your entry guards. The client keeps to the same few, so that few relays ever see your address. Do not delete it without need, also not when you begin to use bridges: the more guards a client uses, the more likely one of them is hostile.
- **`bridges.json`** says which bridge worked. `pt_state` is where the programs for transports keep their files.
- **A debug log**, which `-debug-log <file>` writes, names your guard and the other relays used. That can show which onion services you visited, so do not publish it.

Where memory is limited, as in a container, allow at least 96 MB. With 64 MB, set the environment variable `GOMEMLIMIT=48MiB`, or the client may be killed when it renews the list of relays.

## Library

The packages are building blocks, and some protections exist only if a program puts them together as the [example](../socks/example_test.go) does. It is a complete program that fetches a page through Tor, so start from it.

- **Entry guards** come from `pathselect.Guards`. `pathselect.SelectPath` draws a new guard for every circuit. Circuits for onion services also need `pathselect.Vanguards`. For networks without IPv4, set `Guards.OverIPv6`.
- **The identity of the guard** is checked by `link.Links`, `link.HandshakeWithRelay` and `link.HandshakeWithPinning`, but not by `link.Handshake`.
- **The consensus** has to be checked with `directory.ValidateSignatures` and `directory.ValidateFreshness`.
- **Isolation** comes from `circpool.Assigner`.

[`cmd/tor-client`](../cmd/tor-client) also renews the consensus and connects to onion services. The [API reference](https://pkg.go.dev/github.com/cvsouth/tor-go) has the rest.
