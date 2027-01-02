# headless-client

headless-client is a Go library. It makes a Go client send the same network
fingerprint as Chrome.

A Go client has a fingerprint of its own, from the standard library and from the
packages it builds on:

- `crypto/tls` sends a Go TLS ClientHello.
- `x/net/http2` sends a Go HTTP/2 SETTINGS frame and sorts headers
  alphabetically.
- pion sends a pion DTLS ClientHello.
- `net.Dialer` enables a TCP keepalive timer.

Any of these identifies the client as a Go process. This library replaces them
with the Chrome equivalents.

## Status

The library is in development. The API is unstable and changes without notice.
One profile is available: Chrome 159 on Windows.

## Installation

Go 1.26.1 or later is required.

```
go get github.com/kulikov0/headless-client
```

```go
import "github.com/kulikov0/headless-client"
```

The package is named `headless`.

## Use cases

- Network security research. Measure which surfaces let a passive observer
  distinguish a browser from a non-browser client.
- Crawling and scraping. The HTTP part covers JA3 and JA4, HTTP/2 SETTINGS,
  header order, the priority header and connection reuse, and it works without
  the WebRTC part.
- Testing services that handle non-browser clients differently.

## What it covers

- TLS: Chrome ClientHello through utls, post-quantum signature algorithms with
  a leading GREASE value, the trust_anchors extension, session resumption with
  the pre_shared_key extension.
- HTTP/1.1 and HTTP/2: header order per request destination, Chrome SETTINGS and
  window sizes, pseudo-header order, the RFC 9218 priority header, a connection
  pool with Chrome's per-host limit and idle timeout.
- Headers: user agent, client hints, Accept, Accept-Encoding, Sec-Fetch-*.
- WebSocket: the Chrome upgrade handshake.
- QUIC: the two ClientHellos Chrome produces, transport parameters in Chrome's
  shuffled order with one GREASE, Chrome's Initial datagram size, and Initial
  CRYPTO frames scattered the way Chrome's chaos protector does.
- HTTP/3 and WebTransport: Chrome's control stream and QPACK streams, and the
  WebTransport CONNECT header block.
- WebRTC: DTLS ClientHello extension shuffling, optional DTLS 1.3 mimicry,
  ServerHello extension order on both DTLS versions, no HelloVerifyRequest,
  handshake fragments sized so the datagram fills the MTU, SRTP profile order,
  RTP header extension set, identifiers and order, ICE credential shape, ICE
  keepalive interval.
- SDP: Chrome's session origin, attribute order at the session and the media
  level, one `a=fingerprint` per media section, cname and msid identity
  strings, RTCP feedback set and order per codec, and answers in the offer's
  payload type order.
- TCP: keepalive disabled, as in Chrome.

## Usage

### HTTP

`HTTPClient` returns an `http.Client` with the Chrome TLS, HTTP/2 and connection
pool settings applied.

```go
client := headless.ChromeWindows.HTTPClient()
```

Every call with the same profile returns a client backed by the same transport,
so connections are pooled across call sites. `client.CloseIdleConnections()`
drops that pool.

`Headers` returns the header set for a request destination.

```go
request.Header = headless.ChromeWindows.Headers(headless.DestEmpty)
```

The destinations are `DestDocument`, `DestScript`, `DestEmpty` and
`DestWebSocket`. The destination selects the Accept value, the Sec-Fetch-*
values and the priority value.

`Transport` returns a new transport on every call and takes dial options.

```go
transport := headless.ChromeWindows.Transport(headless.TLSOptions{
	DialContext: proxyDialer.DialContext,
	ServerName:  "example.com",
})
```

`TLSOptions` has three fields. `DialContext` replaces the TCP dial, which is
where a proxy goes. `ServerName` overrides the SNI value. `InsecureSkipVerify`
disables certificate verification.

`HTTPClient` takes no options because it keys its shared transport on the
profile value, and a function field cannot be part of a map key. Use `Transport`
when options are needed.

A custom `DialContext` replaces the dialer that disables the TCP keepalive.
`ChromeDialer` returns that dialer, so a proxy dialer can build on it and keep
the Chrome TCP behavior.

```go
transport := headless.ChromeWindows.Transport(headless.TLSOptions{
	DialContext: headless.ChromeDialer().DialContext,
})
```

The transport sets Chrome's user agent on a request that has no `User-Agent`
header.

### WebSocket

```go
dialer := headless.ChromeWindows.WebSocketDialer(headless.TLSOptions{})
```

The dialer ignores the `HTTP_PROXY` and `HTTPS_PROXY` environment variables.
Pass a proxy through `TLSOptions.DialContext`.

### QUIC and WebTransport

`DialQUIC` opens a QUIC connection with Chrome's handshake.

```go
conn, err := headless.ChromeWindows.DialQUIC(ctx, address, headless.QUICOptions{
	Transport:  headless.QUICWebTransport,
	ServerName: "example.com",
})
```

`QUICOptions` has eight fields. `Transport` selects the ClientHello and is
described below. `ServerName` sets the SNI value and defaults to the host part
of `address`. `ALPN` sets the ALPN list and defaults to `h3`.
`InsecureSkipVerify` disables certificate verification. `EnableDatagrams` is
deprecated, ignored, and will be removed in a later version: RFC 9221 datagrams
are always on, because quiche advertises max_datagram_frame_size on every
connection. `KeepAlivePeriod` and `MaxIdleTimeout` set the matching QUIC timers.
`KeyLogWriter` receives the QUIC session keys.

`QUICConfig` returns the TLS config and the QUIC config without dialing. Use it
when the caller builds its own transport. It does not default `ServerName`:
without `InsecureSkipVerify`, set it unless the dial gives quic-go a host name,
or the certificate check fails.

Chrome sends two different QUIC ClientHellos. `Transport` selects which one to
send. A server sees a different fingerprint for each.

`QUICWebTransport` matches the handshake Chrome sends when a page opens a
WebTransport session. Chrome's WebTransport client creates its own crypto
config and does not pass it to the code that configures the HTTP/3 session
pool. The handshake therefore uses BoringSSL defaults: no ECH extension, no
trust anchors, and BoringSSL's default groups and signature algorithms.

`QUICHTTP3` matches the handshake Chrome sends for an HTTP/3 request. It adds
the values that the HTTP/3 session pool sets: ECH GREASE, the trust anchor IDs,
the groups and key shares of Chrome's own table, and the
google_connection_options transport parameter.

WebTransport takes BoringSSL's default groups and key shares, HTTP/3 takes
Chrome's group table, the one TCP uses. The source tests compare both hellos
with the snapshot.

`WebTransportConnectHeader` returns the header block for the extended CONNECT
request that opens a WebTransport session. It carries Chrome's pseudo-header
order, `sec-webtransport-http3-draft02` and `origin`, and no user agent, as in
Chrome.

```go
header := headless.ChromeWindows.WebTransportConnectHeader("https://example.com")
```

### WebRTC

`SettingEngine` returns a `webrtc.SettingEngine` with the profile applied.

```go
settingEngine, err := headless.ChromeWindows.SettingEngine()
if err != nil {
	return err
}
settingEngine.DetachDataChannels()

api := webrtc.NewAPI(webrtc.WithSettingEngine(settingEngine))
```

Apply caller settings after the call. A pion setting applied later overwrites an
earlier one.

`RegisterHeaderExtensions` registers Chrome's RTP header extensions on a
`webrtc.MediaEngine`. pion registers none by default.

```go
mediaEngine := &webrtc.MediaEngine{}
if err := mediaEngine.RegisterDefaultCodecs(); err != nil {
	return err
}
if err := headless.ChromeWindows.RegisterHeaderExtensions(mediaEngine); err != nil {
	return err
}

api := webrtc.NewAPI(
	webrtc.WithSettingEngine(settingEngine),
	webrtc.WithMediaEngine(mediaEngine),
)
```

The method registers four extensions for audio and thirteen for video. The
identifiers and the order of the `a=extmap` lines match Chrome. They hold across
renegotiation.

Interceptor helpers such as `RegisterDefaultInterceptors` register some of the
same extensions. Registration is keyed on the URI, so the second registration
reuses the first entry.

### Profiles

`headless.ChromeWindows` is the only profile. Each builder returns a copy with
one part changed and leaves the receiver alone.

```go
profile := headless.ChromeWindows.
	WithUILocale(headless.LocaleDe).
	WithDTLS13Mimicry()
```

- `WithUILocale` sends the Accept-Language of Chrome with that UI language, and
  `WithLanguages` the one for that list in Chrome's language settings. Both
  follow Chrome's tables and header rules; the default is `LocaleRu`.

- `WithDTLS13Mimicry` is for peers that negotiate DTLS 1.3. It replaces the
  cipher suite list with Chrome's, keeps only the key shares Chrome offers, sets
  Chrome's signature algorithms, and adds `psk_key_exchange_modes` when pion
  leaves it out. The extensions are still shuffled.
- `WithDTLSGREASE` adds two RFC 8701 GREASE extensions to the DTLS ClientHello,
  an empty one first and a one byte one last. It is off by default because
  Chrome sends neither. Use it only against a rule that matches on the extension
  set.
- `WithClientHelloID` selects a different utls parrot.
- `WithUserAgent` and `WithAcceptLanguage` replace those header values.
- `WithName` sets the string returned by `Name`.

`UserAgent` and `ClientHelloID` return the current values.

A `Profile` is a comparable value. Two profiles with the same fields share one
connection pool.

### TLS key log

If `SSLKEYLOGFILE` is set, the library appends TLS session keys to that file, so
Wireshark can decrypt the capture. The file is opened once per process.

`KeyLogWriter` returns that file, or nil when the variable is unset. Pass it to
`QUICOptions.KeyLogWriter` to log QUIC keys to the same file.

## Method

Values come from Chromium and libwebrtc source. Packet captures verify them.

A value copied from a capture, such as a JA3 string or a `sec-ch-ua` header,
describes one Chrome build. The next Chrome release changes it. This library
ports the code that produces the value. Changing `measuredChromeMajorVersion` in
`profile.go` regenerates the `sec-ch-ua` brand list. The `priority` values are
derived from the blink-to-net priority chain, so they cover request destinations
that were never captured.

The TLS ClientHello starts from the utls Chrome 133 parrot, the newest Chrome
parrot in a utls release. Chrome 159 leads its signature algorithms with a GREASE
value and the ML-DSA schemes `0x0904`, `0x0905` and `0x0906`, and sends the
trust_anchors extension (`0xca34`) with the sorted IDs of its compiled-in root
store. The library adds both, draws the GREASE value per connection as BoringSSL
does, and permutes trust_anchors with the other extensions. Chrome replaces the
list when its root store component is newer than the compiled one; component
1868, current on 2026-12-29, carries the same version 45 and the same 28 IDs.

Fifteen of those IDs name intermediates, such as Google's WR2. A server that
matches one sends the leaf alone, as Google does over QUIC. The library keeps
the certificates behind the IDs in `trustanchors.pem` and verifies with them as
intermediates, so trust still ends at a root the system holds.

### Chromium source snapshots

`internal/cmd/chromesource` reads the Chromium, BoringSSL and quiche files that
produce each value, at a release tag and the revisions its DEPS pins. It writes
`testdata/chromesource/<version>.json`, and the root tests compare the library
against the snapshot of `measuredChromeMajorVersion`. See
[update-deps/README.md](update-deps/README.md#chromesource).

### Capture fixtures

`wirediff -fingerprint` writes the distinct hellos of stand captures of official
Chrome to `testdata/chromecapture/<version>.json`, per transport and apart for
fresh and resumed connections, with per-connection values masked. The root tests
build the library's fresh and resumed TCP hellos and its HTTP/3 and WebTransport
hellos on the wire and compare them with it.

libwebrtc calls `SSL_CTX_set_permute_extensions` on its SSL context. BoringSSL
then permutes the extension table when it builds a ClientHello, and does not
consult the permutation when it builds a ServerHello. This library shuffles the
ClientHello extensions on every handshake and sends a fixed order in the
ServerHello. Measured: 13 ClientHellos with 13 distinct orders, 12 ServerHellos
with one order.

libwebrtc does not call `SSL_CTX_set_grease_enabled`. Chrome sends no GREASE
extension in DTLS, so `WithDTLSGREASE` is off by default.

The `stand` directory contains a Docker capture stand. It runs a pinned Chromium
and a client built with this library in separate network namespaces, and diffs
their traffic. A page with two `RTCPeerConnection` objects connected to each
other produces a Chrome DTLS handshake in the browser loopback capture. It needs
no call and no account.

## Tests

```
go test ./...
```

The tests check the values the library produces.

- The source tests compare the Accept header, the brand tables, the TLS
  signature algorithms, groups, key shares and trust anchors, the QUIC groups,
  the Accept-Language tables, and the state of every feature and feature param
  read in the code the manifest covers with the Chromium source snapshot. The
  Accept-Language rules also run Chromium's own test cases.
- The capture tests compare the fresh and resumed TCP hellos and the HTTP/3 and
  WebTransport hellos the library sends with captures of official Chrome.
- The client hint tests reproduce Chromium's brand generator across versions.
- The header tests check the order and the values for each request destination.
- The DTLS tests run the ClientHello hook over a pion ClientHello and read back
  the extension order and the cipher suite list. One test builds a real pion
  client against a socket that never answers and checks the extension set the
  mimicry produces.
- The ICE test builds a peer connection and reads the credential lengths out of
  the offer.
- The transport tests run against a local server and check connection reuse.

Every vendored patch has a guard test that fails when a regeneration loses it.
`internal/chromehttp2` and `quic` keep their guards inside the tree, and their
scripts copy them back after each run. The guards for `internal/dtls`,
`internal/ice`, `webrtc` and `websocket` are in the root package, because those
scripts delete every test file in the tree they rewrite.

## Known gaps

The following gaps are scheduled. Gaps that will not be addressed are under
[Out of scope](#out-of-scope).

### HTTP

- Chrome takes its UI language from the Windows display language, which the
  library cannot see. Pass it to `WithUILocale`, or the profile sends ru.
- sec-ch-ua-platform is the only client hint value that was not read from
  Chromium source. The code branch that produces it is confirmed. The Windows
  spelling is not confirmed.
- HTTP/2 HEADERS frames carry no priority. Chrome sets exclusive and a weight
  from the request priority.
- Accept-CH that a server delivers in ALPS is ignored, so no high-entropy
  client hints follow. On Google hosts Chrome also sends x-browser-channel,
  x-browser-year, x-browser-validation and x-browser-copyright.
- An HTTP_1_1_REQUIRED error reaches the caller. Chrome marks the host and
  retries on a connection that offers only http/1.1 and no ALPS
  (http_server_properties.cc, MaybeForceHTTP11).

### QUIC

- No session resumption, so no pre_shared_key or early_data.
- No initial_round_trip_time (0x3127). Chrome sends it with a cached RTT for the
  server, on 2G or 3G connections, or when the QUIC field trial sets
  initial_rtt_for_handshake_milliseconds (quic_session_pool.cc,
  ConfigureInitialRttEstimate).
- No ECCP connection option. Chrome's search engine preconnect, on by default
  (kSearchEnginePreconnect2), opens QUIC to the default search engine with
  google_connection_options ORIGECCP (search_engine_preconnector.cc,
  GetConnectionKeepAliveConfig).

### WebRTC

- The codec set and payload types in the SDP are pion defaults. A server that
  reads the offer can detect them. The attribute order, identity strings and
  RTCP feedback lines already match Chrome.
- No keepalive is sent to the STUN and TURN servers. Chrome sends one every 10 s
  to each, in addition to the peer keepalive. Over a 301 s capture this library
  sent four packets to its STUN server and six to its TURN server, all in two
  gathering rounds, then nothing for the remaining 218 s.
- The RTCP packet format and cadence on the wire have not been audited. The
  feedback types negotiated in the SDP match Chrome.
- The ICE candidate priority is one number that packs the candidate type, a
  local preference and the component. pion always writes 65535 as the local
  preference, so a host candidate gets 2130706431 where the reference capture
  shows 2122260223. A server that reads the offer sees it. Anyone reading a STUN
  binding request sees it as well. Chrome's local preference there is
  32542 = 127 << 8 | 30: the preference of the first network, then the IPv4
  address precedence (libwebrtc candidate.cc, Candidate::GetPriority;
  network.cc, MergeNetworkList).

### Behavior

- The profile reports Windows. The TCP and IP layers report the real host OS.
  Run the client on the operating system that the profile names. Profiles for
  other platforms are planned.
- The cipher order and the ECH GREASE AEAD are always those of a CPU with AES
  hardware, even on a phone. Chrome on a CPU without it puts ChaCha20 first
  (ssl_cipher.cc, EVP_has_aes_hardware), so the planned mobile profiles must
  follow the device.
- The client sends no speculative traffic. Chrome preconnects, prefetches, and
  requests favicons and revocation lists. The planned fix is to replay a real
  page load, using the request destinations and priorities in this library.

## Out of scope

- Headers added by the caller sort after the Chrome headers. Chrome's order for
  an arbitrary header set follows a hash bucket order, which cannot be
  reproduced from a table.
- TURN over DTLS uses upstream pion without a ClientHello hook, so that
  handshake is not mimicked. libwebrtc implements this transport, so a server
  that offers it would see a pion handshake where Chrome sends its own. The
  branch runs only on a `turns:` URL with `transport=udp`, which no server in
  the measured traffic hands out, and a bare `turns:` resolves to TCP.
- Host ICE candidates are not hidden behind mDNS `.local` names. Chrome hides
  them only when the origin has no media permission, so the behaviour differs
  between calls. One reference capture carries 214 candidates and none is mDNS.
  In another, the remote peer offered two `.local` candidates and this library
  resolved them over mDNS. Hiding our own unconditionally would be wrong for the
  first case, and the condition that decides it is not visible from our side.

## Open questions

The ICE keepalive interval is set to 2656 ms, a measured value. libwebrtc sets
`kStrongAndStableWritableConnectionPingInterval` to 2500 ms, and reading the
scheduler in `wrapping_active_ice_controller.cc` predicts 2500 ms. The 156 ms
difference has no explanation.

Four causes were ruled out by measurement.

- RTT. The value is the same at 0.05 ms and at 60 ms.
- Capture noise. The standard deviation of the period is smaller than the RTT
  spread of the path.
- Timer drift. The offset is the same on a Mac and in a Linux container.
- A bimodal distribution hidden by the mean. The medians agree.

The measurement covers five datasets, two machines and three services, with
medians within 0.5 ms. All reference captures are Chrome on Linux, and the
profile reports Windows.

This library is configured for 2656 ms. The measured median is 2657 ms, over 65
intervals on each of two peer connections. The ICE task loop resets its timer
after the task runs, which adds the extra millisecond.

## Layout

`internal/dtls`, `internal/ice`, `internal/chromehttp2`, `quic`, `webrtc`, and
`websocket` are vendored. They are copies of upstream packages with fingerprint
patches applied. Do not edit them by hand. Run the scripts in `update-deps` to
regenerate them. Guard tests fail if a regenerated tree loses a patch.

`internal/chromehttp1` is not vendored. It is an HTTP/1.1 request writer and
connection pool written for this library, because `net/http` sorts header names.

See [update-deps/README.md](update-deps/README.md) and
[stand/README.md](stand/README.md).
