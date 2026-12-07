# Architecture

This document answers the six pre-implementation questions from the project brief and describes how the engine is built.

## 1. VpnService: what it gives us

`android.net.VpnService` creates a TUN interface. The parts this design relies on:

| Builder API | Used for |
|---|---|
| `addAddress` / `addRoute` | **Routes decide which packets enter the tunnel.** Traffic that matches no VPN route goes over the physical network as usual (split tunnel). |
| `addDnsServer` | The resolver addresses that every app on the VPN network uses through the system resolver (`getaddrinfo`, `InetAddress`, OkHttp, Cronet, Chromium's stub, native code). |
| `addDisallowedApplication` | Keeps our own sockets out of the tunnel (no DNS loops) and implements the user's exclusion list. |
| `allowFamily(AF_INET / AF_INET6)` | Without it, Android **blocks** any address family the VPN has no route for. We call it for both families so unrouted traffic keeps flowing. |
| `setUnderlyingNetworks` + `setMetered(false)` | The VPN network inherits transport and metered status from Wi-Fi or mobile data, so apps don't see Wi-Fi as metered. |
| `setBlocking(false)` | The TUN fd is polled with `Os.poll` together with a wake-up pipe, so the reader thread can shut down cleanly. |
| `SUPPORTS_ALWAYS_ON` | Works with *Settings › Network › VPN › Always-on*. That is the most robust way to keep protection on across reboots and process deaths. |

Android allows only one active VPN at a time.

## 2. Packet-processing architecture

```
 ┌──────────── any app ────────────┐
 │ getaddrinfo / OkHttp / Cronet … │
 └───────────────┬─────────────────┘
                 │ DNS (UDP or TCP :53) to 10.53.111.53 / fd53:6e73:6279::53
                 ▼                       (the only routes into tun0)
 ┌─────────────────────────── DNS Bypass process (excluded from its own VPN) ───────────────────────────┐
 │ PacketProcessor ── poll(tun, wakepipe) → read → IpPacket.parse (IPv4/IPv6)                            │
 │       │                                                                                              │
 │ DnsInterceptor ── UDP → resolve → reply packet (truncated + TC if over the client's UDP limit)        │
 │       │        └─ TCP → TcpDnsHandler (minimal RFC 7766 endpoint; RST for :853 and other ports)       │
 │       ▼                                                                                              │
 │ DnsResolver ── DnsCache (LRU, TTL-aged) ── BlockedDomainRegistry (persisted JSON)                     │
 │       │                         │                                                                    │
 │ SystemDnsClient                 DohClient (RFC 8484 POST)                                            │
 │  ISP resolvers from             Cloudflare → Google → custom; bootstrap IPs;                         │
 │  LinkProperties, sockets        TLS validated against system CAs; HTTP/2 keep-alive;                 │
 │  bound to the physical network  sockets bound to the physical network                                │
 └──────────────────────────────────────────────────────────────────────────────────────────────────────┘
                 ▲
 App then connects to the *real* IP: TCP / TLS(SNI) / HTTP/2 / QUIC / WebSocket go straight out
 over Wi-Fi or mobile data. These packets never enter tun0.
```

`NetworkMonitor` tracks the physical network and its DNS servers. On every change (Wi-Fi ↔ mobile, DNS change, loss) the service updates `setUnderlyingNetworks`, flushes the DoH connection pool and the answer cache (a different ISP may answer differently), and rechecks known-blocked domains.

### Decision logic (`DnsResolver`)

| Network resolver says | Action | DoH used? | Domain flagged? |
|---|---|---|---|
| *Local or reverse name* (`*.lan`, `*.local`, `home.arpa`, `*.in-addr.arpa`, single-label names) | network resolver only. Never sent to DoH, since that would leak LAN details | never | never |
| Public addresses | serve it | no (unless "verify every lookup") | no |
| NXDOMAIN / SERVFAIL / REFUSED | ask DoH. If DoH has real data, serve DoH | yes | only if DoH proves it exists |
| `0.0.0.0`, `127/8`, `::`, `::1`, multicast/broadcast | ask DoH, serve DoH | yes | yes |
| User-listed or learned block-page IP | ask DoH, serve DoH | yes | yes |
| Private address only (RFC 1918 / ULA) | ask DoH. Keep the private answer if DoH agrees or doesn't know the name (intranet) | yes | only if DoH has a different public address |
| Empty A answer | ask DoH | yes | only if DoH has addresses |
| Empty AAAA answer | serve it (no IPv6 is normal) | no | no |
| Timeout, and the resolver answered other names in the last 60 s | serve DoH (per-domain packet dropping is a censorship technique) | yes | yes |
| Timeout, and the resolver answers nothing | serve DoH as a plain fallback | yes | **no** (network problem, not censorship) |
| Anything, but DoH is down | serve the network answer, uncached. Never fabricate | tried | no |
| Everything down | SERVFAIL | tried | no |

A domain is flagged only when two resolvers disagree in a way that proves tampering. A genuine NXDOMAIN, where both resolvers say the name doesn't exist, is served and cached, never flagged.

**Known-blocked domains** go straight to DoH for every record type (A, AAAA, HTTPS/SVCB…). If a known-blocked domain is queried and its last check is over 60 s old, a background recheck asks the network resolver again and drops the flag once it answers honestly. Every flagged domain is also rechecked at startup and after network changes.

**Verify-every-lookup mode** (off by default) also compares honest-looking answers with DoH in the background. ISP block pages often serve many unrelated sites from one public IP. An ISP address that disagrees with DoH for 5 distinct sites, and has never appeared in a DoH answer, is learned as a block page and persisted. This catches ISPs that redirect to a public block-page server rather than a sinkhole.

### Caching

| Kind | Lifetime |
|---|---|
| Honest network answer | record TTL, capped at the configured maximum (default **10 min**), minimum 10 s |
| DoH answer | record TTL, capped at the configured maximum |
| Negative answer (NXDOMAIN) | SOA minimum, capped at 5 min |
| Fallback after a network-resolver failure | ≤ 60 s |
| Blocked-domain recheck interval | **1 min** |

Cached responses are served with TTLs aged by the time spent in the cache. Concurrent identical queries share one upstream resolution.

## 3. Limitations of transparent DNS interception

These are inherent to fixing censorship at the DNS layer. They are not bugs.

1. **Only DNS censorship is bypassed.** If the ISP also blocks by IP address, by TLS SNI (DPI) or by HTTP Host, the correct IP still won't connect. Defeating that requires tunnelling traffic through a remote proxy or VPN, which contradicts the brief ("all traffic should remain on the device"). Blocked domains become reachable *when their servers are reachable*, which is what the acceptance criterion asks for.
2. **Apps with their own encrypted DNS** (Firefox TRR, Chrome "Secure DNS" set to a custom provider, some messengers) never ask the system resolver, so this app never sees their lookups. They are normally not censored anyway, since DoH can't be poisoned by the ISP.
3. **Apps with hardcoded plaintext resolvers** (UDP to `8.8.8.8:53` directly) bypass the system resolver. If the ISP transparently hijacks port 53, those apps still get poisoned answers. Capturing them would mean routing well-known resolver IPs into the tunnel and forwarding their non-DNS traffic. Not implemented.
4. **Apps with hardcoded IPs** don't use DNS, so this app has no effect on them.
5. **Private DNS in strict mode** (a hostname) makes Android send all lookups to that DoT server directly. The dashboard warns about it. That server usually avoids ISP censorship anyway.
6. **Stale answers from before activation.** Android's resolver and individual apps cache DNS answers. A poisoned answer cached before the VPN started can last until its TTL expires. Toggling airplane mode or restarting the app clears it.
7. **One VPN at a time.** This can't run alongside another VPN app. Work profiles have their own VPN.
8. **CDN locality.** Cloudflare's DoH doesn't forward client-subnet information, so bypassed domains may resolve to a slightly less local CDN node.
9. **IPv6-only (NAT64) networks.** DoH answers have no DNS64 synthesis. IPv4-only blocked sites rely on Android's 464XLAT (CLAT) to reach IPv4 literals, which is standard on IPv6-only mobile networks.
10. **No DNSSEC validation** is added. DNSSEC records pass through untouched.
11. **First lookup of a newly blocked domain** costs one network-resolver round trip plus one DoH round trip. Later lookups go straight to DoH or the cache.

## 4. TCP/UDP forwarding: why there is no tun2socks

tun2socks-style engines (go-tun2socks, hev-socks5-tunnel, lwIP-based stacks) terminate every TCP and UDP flow in userspace and re-originate it. They are the right tool when all traffic must be routed somewhere else. Here it is never needed:

- Censorship is at the DNS layer. Once an app has the correct IP, the kernel can deliver the connection itself.
- Routing all traffic through a userspace stack would add CPU and battery cost, MTU and fragmentation issues, UDP/QUIC NAT problems and a large new attack surface. It would buy nothing for DNS-level blocking.
- A DNS-only tunnel carries a few packets per second. The reader thread sleeps in `poll(2)` the rest of the time.

The one place where TCP must be spoken is DNS-over-TCP (truncated answers, RFC 7766). `TcpDnsHandler` is a deliberately minimal endpoint: one local address, port 53 only, a lossless local TUN peer, in-order delivery with duplicate ACKs, no retransmission or congestion control. Any other port gets an RST.

If IP/SNI-level blocking ever needs to be addressed, `hev-socks5-tunnel` (C, small, actively maintained) would be the candidate engine, combined with a remote proxy. That is a different product.

## 5. Preserving the original destination

Nothing is rewritten. The app's own connection packets never pass through the tunnel. The destination IP is the true one from DoH, and the port, TLS ClientHello (SNI, ALPN, ECH), HTTP/2, QUIC and WebSocket upgrade all come from the app itself. No certificate is touched, and no traffic can be decrypted because none is ever seen.

The hostname → IP association is the DNS answer itself. `DnsCache` keeps it for its TTL. `BlockedDomainRegistry` keeps the list of names needing DoH across restarts.

For DNS replies, the response leaves from the exact address and port the query was sent to, with the client's transaction ID and its exact question bytes (preserving 0x20 case randomisation).

## 6. Conflicts with Private DNS, DoH, DoT and QUIC

| Feature | Behaviour |
|---|---|
| Private DNS **Off** | All lookups come to the app. |
| Private DNS **Automatic** (default on most phones) | Android probes DoT on port 853 to the VPN's DNS server. The app answers with an RST, Android falls back to port 53, and lookups come to the app. Covered by `TcpDnsHandlerTest.otherPortsAreReset`. |
| Private DNS **strict** (hostname) | Android talks DoT straight to that server, and the app sees nothing. The dashboard shows a warning. |
| Chrome Secure DNS **automatic** | Chrome only upgrades when the system resolver is a known DoH provider. The virtual address isn't, so Chrome uses the system resolver and comes through the app. |
| App-level DoH/DoT with a fixed provider | Bypasses the app (see limitation 2). |
| QUIC / HTTP/3 | Never enters the tunnel, so it is unaffected. For known-blocked domains, HTTPS/SVCB records (ALPN and ECH hints) also come from DoH. |
| Our own DoH traffic | Leaves on sockets bound to the physical network from a UID excluded from the VPN, so it can never loop. DoH hostnames resolve from fixed bootstrap IPs, never from the ISP's DNS. |

## Component map

| Brief | Implementation |
|---|---|
| `DnsInterceptor` | `vpn/DnsInterceptor.kt` |
| `DnsResolver` | `dns/DnsResolver.kt` (decision engine), `dns/PoisonDetector.kt` (classification), `dns/UpstreamDns.kt` (network resolver) |
| `DohClient` | `dns/DohClient.kt` (+ `BootstrapDns`, `DohProviders`) |
| `DnsCache` | `dns/DnsCache.kt` |
| `BlockedDomainRegistry` | `dns/BlockedDomainRegistry.kt` |
| `VpnServiceManager` | `vpn/VpnServiceManager.kt` (control), `vpn/BypassVpnService.kt` (lifecycle) |
| `PacketProcessor` | `vpn/PacketProcessor.kt`, `net/IpPacket.kt` |
| `TrafficRouter` | `net/TrafficRouter.kt` (what enters the tunnel; see §4 and §5) |
| `ConnectionManager` | `net/TcpDnsHandler.kt` (the only connections the app terminates) |
| `NetworkMonitor` | `net/NetworkMonitor.kt` |
| `SettingsRepository` | `settings/SettingsRepository.kt`, `settings/AppSettings.kt` |

## Security properties

- No TLS interception, no certificate installation, no traffic decryption. Non-DNS traffic never reaches the app.
- DoH only over HTTPS with certificate and hostname validation against **system** CAs (`network_security_config.xml` excludes user CAs and cleartext). `LiveDohTest.tlsCertificateIsValidated` checks that a certificate mismatch is rejected.
- DNS answers are only taken from the network's own resolver or the configured DoH providers. Network-resolver replies with a wrong transaction ID are discarded.
- Local-network and reverse-DNS names are never sent to DoH providers.
- Nothing is uploaded. Per-query logs are **off by default**, kept in memory only, and cleared when protection stops. The blocked-domain list and settings stay in app-private storage and are excluded from cloud backup and device transfer.
