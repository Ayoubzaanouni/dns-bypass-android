# DNS Bypass for Android

System-wide bypass of ISP DNS censorship. Turn it on once, and every app on the phone (browsers, streaming, games, messengers, apps with native sockets) can resolve domains the ISP's DNS hides or falsifies.

It is **not** a traditional VPN. Android's `VpnService` is used only to receive the phone's DNS lookups. All other traffic goes directly over Wi-Fi or mobile data, untouched.

## How it works

1. The app's local VPN registers a virtual DNS server (`10.53.111.53`, `fd53:6e73:6279::53`). Only those two addresses are routed into the tunnel.
2. Each lookup is first sent to the network's own (ISP) resolver.
3. If the answer looks tampered with (NXDOMAIN, `0.0.0.0`, `127.0.0.1`, empty, a block-page IP, or the query silently dropped), the app asks **DNS-over-HTTPS** (Cloudflare, then Google, or a custom provider).
4. The DoH answer replaces the ISP's only when it proves tampering. A domain that really doesn't exist stays NXDOMAIN.
5. The app connects to the real IP itself. TLS/SNI, HTTP/2, HTTP/3/QUIC and WebSockets are never touched.

Confirmed-blocked domains are remembered across restarts, sent straight to DoH, and rechecked every minute while in use.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full design, the decision table, conflicts with Private DNS / DoH / QUIC, and the known limitations.

## Features

- UDP and TCP DNS, IPv4 and IPv6, EDNS(0) size handling with TC → TCP retry
- Cloudflare / Google / custom DoH with failover, fixed bootstrap IPs, TLS validation, HTTP/2 keep-alive
- Distinguishes network failures from censorship; never fabricates answers
- TTL-respecting cache (honest answers ≤ 10 min, configurable), request coalescing
- Persistent blocked-domain list with background rechecks
- Optional "verify every lookup" mode that learns ISP block-page IPs
- Follows Wi-Fi ↔ mobile transitions; supports Always-on VPN, start on boot, sticky restart
- Per-app exclusions, local-only diagnostics (off by default)
- In-app updates from GitHub releases, signature-checked
- Warns about Private DNS and opens the right settings screen
- Jetpack Compose UI: dashboard, settings, logs

## Requirements

- Android 10 (API 29) or newer; targets Android 15 (API 35)
- To build: JDK 17 and the Android SDK (platform 35, build-tools 35)

## Build

```bash
# Point Gradle at the SDK (Android Studio does this automatically)
echo "sdk.dir=$HOME/Android/Sdk" > local.properties

./gradlew testDebugUnitTest    # unit tests (offline)
./gradlew assembleDebug        # app/build/outputs/apk/debug/app-debug.apk
./gradlew assembleRelease      # app/build/outputs/apk/release/app-release.apk
```

Or open the folder in Android Studio and run the `app` configuration.

### Release signing

The release build is signed when a git-ignored `keystore.properties` exists at the project root:

```properties
storeFile=/absolute/path/to/release.jks
storePassword=…
keyAlias=dnsbypass
keyPassword=…
```

Create a key with:

```bash
keytool -genkeypair -keystore release.jks -storetype PKCS12 -alias dnsbypass \
  -keyalg RSA -keysize 3072 -validity 10000 -dname "CN=DNS Bypass"
```

Without the file, `assembleRelease` produces an unsigned APK. **Back up the keystore**: Android only accepts updates signed with the same key.

## Install and use

```bash
adb install -r app/build/outputs/apk/release/app-release.apk
```

1. Open **DNS Bypass** and press **Start protection**, then accept Android's VPN prompt.
2. Optional: *Settings › Network & internet › VPN › DNS Bypass › Always-on VPN* keeps it running across reboots.
3. If *Private DNS* is set to a hostname, set it to **Automatic** or **Off** (see below). The app warns you and has a button that takes you there.

The debug build installs side by side as `app.dnsbypass.debug`.

### ⚠️ Private DNS must be "Automatic" or "Off"

If Android's **Private DNS** is set to a hostname (for example `dns.google` or `dns.adguard.com`), Android sends every lookup straight to that server and **bypasses DNS Bypass completely**: the app never sees the lookups and can't unblock anything.

**The app checks this for you.** When Private DNS is set to a hostname, the Status screen shows a red **"Private DNS is blocking DNS Bypass"** card. Its **Open Private DNS settings** button takes you to the right screen. Pressing *Start protection* in that state also warns you first. Once you've changed the setting and come back, the card disappears.

To change it by hand:

| Phone | Path |
|---|---|
| Pixel / stock Android | Settings › Network & internet › **Private DNS** |
| Samsung | Settings › Connections › More connection settings › **Private DNS** |
| Xiaomi / Redmi / POCO | Settings › Connection & sharing › **Private DNS** |
| Other brands | Settings › search for "Private DNS" |

Choose **Automatic** (recommended) or **Off**, then tap **Save**.

> Android has no shortcut that opens the Private DNS dialog itself, so the button opens the *Network & internet* screen where it's listed (Pixel / stock Android). On other brands it may open the main Settings screen. Use the table above.

## Updates

The app updates itself from this repository's [GitHub releases](https://github.com/Ayoubzaanouni/dns-bypass-android/releases):

- When the app opens (at most every 12 hours), it checks for a newer release. *Settings › Updates* has a manual **Check for updates** button and a switch to turn automatic checks off.
- When there is one, the Status screen shows **Update available**. Tap **Update now**: the first time, Android asks you to allow DNS Bypass to install apps. The APK is downloaded and checked, then Android shows its usual "Update this app?" confirmation.
- If protection was on, it restarts by itself after the update.

Before installing, the app checks that the file matches GitHub's SHA-256 checksum, has the same package name, has a higher version and is **signed with the same key** as the installed app. Android enforces the key check too, so a tampered APK can't be installed.

Versions before 0.2.0 have no updater: install 0.2.0 once by hand, and later versions update in-app.

**Publishing an update:** bump `versionCode` and `versionName` in `app/build.gradle.kts`, build `assembleRelease` with the same keystore, then attach the APK to a GitHub release tagged `vX.Y.Z` (pre-releases count, drafts don't). The asset name must end in `.apk` and not contain `debug`.

## Debugging

**Logs in the app.** Settings › Logging › *Bypasses & errors* or *All queries*. The Logs tab then shows, for each lookup, the network resolver's answer, the DoH answer, whether the bypass was used, the provider and the latency. Logs live in memory only.

**logcat**

```bash
adb logcat -s BypassVpnService PacketProcessor AndroidRuntime
```

**Simulate a censoring ISP on the emulator.** AdGuard's public resolver sinkholes ad domains to `0.0.0.0`, which is exactly what a censoring ISP does:

```bash
emulator -avd <name> -dns-server 94.140.14.14
adb shell appops set app.dnsbypass.debug ACTIVATE_VPN allow   # pre-approve the VPN prompt
adb shell am start-foreground-service -n app.dnsbypass.debug/app.dnsbypass.vpn.BypassVpnService -a app.dnsbypass.action.START
adb shell ping -c1 doubleclick.net    # resolves to a real address instead of 0.0.0.0
```

**Live DoH tests** (real Cloudflare and Google, TLS validation, full resolver):

```bash
LIVE_DOH=1 ./gradlew testDebugUnitTest --tests '*LiveDohTest*'
```

**Inspect the VPN state**

```bash
adb shell dumpsys connectivity | grep -A3 "VPN"
adb shell dumpsys activity services app.dnsbypass
```

## Tests

`./gradlew testDebugUnitTest` runs 79 JVM tests (plus 3 opt-in live tests):

| Area | Tests |
|---|---|
| DNS wire format (compression, truncation, TTL aging, 0x20) | `DnsMessageTest` |
| Poisoning detection, block-page learning, split-horizon | `PoisonDetectorTest` |
| Decision engine: plan scenarios 1–7, caching, rechecks, coalescing, local names | `DnsResolverTest` |
| DoH: RFC 8484 POST, failover, bootstrap without system DNS | `DohClientTest` |
| Network resolver over real UDP/TCP sockets, TC → TCP, anti-spoofing | `SystemDnsClientTest` |
| IPv4/IPv6 packets and checksums | `PacketTest` |
| DNS-over-TCP endpoint, RST on port 853 | `TcpDnsHandlerTest` |
| Packet in → poisoned ISP → correct packet out, UDP truncation | `DnsInterceptorTest` |
| Persistence and recheck rate limiting | `BlockedDomainRegistryTest` |
| Update check: version comparison, release selection, GitHub API | `UpdateCheckerTest` |

### Verified on an Android 15 emulator

The emulator's network resolver was made to censor like an ISP: inside the emulator, iptables DNAT sent its resolver traffic to AdGuard DNS, which answers `0.0.0.0` for ad domains. Results with the app running (debug and R8-minified release builds):

- Censored domains (`*.doubleclick.net`, `*.googlesyndication.com`…) resolved to their real addresses for every process using the system resolver. Without the app they resolved to `127.0.0.1` / `0.0.0.0`.
- Unblocked domains resolved exactly as before. A nonexistent domain stayed "unknown host" and was not flagged.
- A plain TCP socket (`nc`) to a bypassed host received the real server's HTTP response.
- Only `10.53.111.53/32` and `fd53:6e73:6279::53/128` were routed into `tun0`. The VPN network was reported validated and unmetered.
- The VPN survived Wi-Fi → mobile data → Wi-Fi, and bypassing kept working on each network.
- Stopping the service removed the VPN, and censorship returned.
- Detected domains were persisted to `blocked_domains.json`. The Logs screen showed network vs. encrypted answers per lookup.

### Plan test matrix

| # | Scenario | Status |
|---|---|---|
| 1 | Normal resolution | unit tests + emulator |
| 2 | ISP NXDOMAIN | unit tests |
| 3 | ISP `0.0.0.0` | unit tests + emulator |
| 4 | ISP `127.0.0.1` | unit tests |
| 5–7 | Cloudflare / Google / both unavailable | unit tests (`DohClientTest`, `DnsResolverTest`) |
| 8 | IPv4-only | emulator with the IPv6 resolver blocked; not a real IPv4-only network |
| 9 | IPv6-only (NAT64) | **not tested** (see limitation 9 in the architecture doc) |
| 10 | Wi-Fi ↔ mobile | emulator |
| 11 | Native sockets | emulator (`getaddrinfo` + raw TCP) |
| 12 | HTTP/3 | not tested directly. QUIC never enters the tunnel by construction |
| 13 | Apps with their own encrypted DNS | not tested. They bypass the app (documented limitation) |
| — | Battery | not measured. Idle cost is a thread blocked in `poll(2)`, and only DNS packets are handled |

Still worth doing on physical phones: an ISP that really censors, an IPv6-only carrier, and several OEM ROMs.

## Project layout

```
app/src/main/java/app/dnsbypass/
  dns/       DNS codec, cache, poisoning detector, resolver engine, DoH and network clients
  net/       IP/UDP/TCP packets, DNS-over-TCP endpoint, network monitor, tunnel routing
  vpn/       VpnService, TUN I/O loop, DNS interceptor, start/stop helpers
  settings/  DataStore-backed settings
  state/     Observable service state and statistics
  ui/        Jetpack Compose screens
  boot/      Start-on-boot receiver
```

## Privacy

DNS lookups are only sent to your network's resolver (as without the app) and, for suspicious answers, to the DoH provider you enabled. The only other connection is the update check to `api.github.com`, which can be turned off. Nothing else leaves the device. There is no analytics or telemetry.
