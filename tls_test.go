package headless

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	utls "github.com/refraction-networking/utls"
)

func encoded(t *testing.T, newWriter func(io.Writer) (io.WriteCloser, error), body []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer, err := newWriter(&buffer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	return buffer.Bytes()
}

func decodedResponse(encoding string, body []byte) *http.Response {
	response := &http.Response{
		Header:        http.Header{"Content-Encoding": {encoding}, "Content-Length": {fmt.Sprint(len(body))}},
		ContentLength: int64(len(body)),
		Body:          io.NopCloser(bytes.NewReader(body)),
	}
	decompressResponse(response)

	return response
}

func gzipWriter(w io.Writer) (io.WriteCloser, error) { return gzip.NewWriter(w), nil }

func zlibWriter(w io.Writer) (io.WriteCloser, error) { return zlib.NewWriter(w), nil }

func brotliWriter(w io.Writer) (io.WriteCloser, error) { return brotli.NewWriter(w), nil }

func zstdWriter(w io.Writer) (io.WriteCloser, error) { return zstd.NewWriter(w) }

func TestResponsesDecodeEveryEncodingChromeAccepts(t *testing.T) {
	body := bytes.Repeat([]byte("chrome "), 1000)
	tested := map[string]bool{}
	for _, test := range []struct {
		name, encoding string
		newWriter      func(io.Writer) (io.WriteCloser, error)
	}{
		{"gzip", "gzip", gzipWriter},
		{"zlib deflate", "deflate", zlibWriter},
		{"raw deflate", "deflate", func(w io.Writer) (io.WriteCloser, error) { return flate.NewWriter(w, flate.DefaultCompression) }},
		{"br", "br", brotliWriter},
		{"zstd", "zstd", zstdWriter},
	} {
		tested[test.encoding] = true
		response := decodedResponse(test.encoding, encoded(t, test.newWriter, body))
		got, err := io.ReadAll(response.Body)
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("%s: read %d bytes, %v; want the %d bytes sent", test.name, len(got), err, len(body))
		}
		if response.Header.Get("Content-Encoding") != "" || response.Header.Get("Content-Length") != "" || response.ContentLength != -1 {
			t.Fatalf("%s: Content-Encoding %q, Content-Length %q and %d stay after decoding", test.name,
				response.Header.Get("Content-Encoding"), response.Header.Get("Content-Length"), response.ContentLength)
		}
	}
	for _, encoding := range chromeContentEncodings {
		if !tested[encoding.name] {
			t.Fatalf("Accept-Encoding offers %s and no case decodes it", encoding.name)
		}
	}
}

func TestResponsesDecodeLikeChromeAtTheEdges(t *testing.T) {
	first := encoded(t, gzipWriter, []byte("first"))
	firstBrotli := encoded(t, brotliWriter, []byte("first"))
	for _, test := range []struct {
		name, encoding string
		body           []byte
		want           string
		fails          bool
	}{
		{"empty gzip", "gzip", nil, "", false},
		{"empty deflate", "deflate", nil, "", false},
		{"empty br", "br", nil, "", false},
		{"empty zstd", "zstd", nil, "", false},
		{"a second gzip member", "gzip", append(slices.Clone(first), encoded(t, gzipWriter, []byte("second"))...), "first", false},
		{"bytes after a gzip member", "gzip", append(slices.Clone(first), "trailing"...), "first", false},
		{"bytes after a br stream", "br", append(slices.Clone(firstBrotli), "trailing"...), "first", false},
		// Chrome ends a truncated body quietly; here it fails on purpose.
		{"a truncated br stream", "br", firstBrotli[:len(firstBrotli)-1], "first", true},
		{"not gzip", "gzip", []byte("plain text"), "", true},
		{"not br", "br", []byte{0xff, 0xff, 0xff, 0xff}, "", true},
		// zlib accepts the header and fails on the first block, so Chrome
		// replays the body as raw deflate, which holds one stored block.
		{"raw deflate behind a zlib header", "deflate", []byte{0x78, 0x01, 0x00, 0xfe, 0xff, 0x41, 0x01, 0x00, 0x00, 0xff, 0xff}, "A", false},
	} {
		got, err := io.ReadAll(decodedResponse(test.encoding, test.body).Body)
		if (err != nil) != test.fails || string(got) != test.want {
			t.Fatalf("%s: read %q, %v; want %q, failing %t", test.name, got, err, test.want, test.fails)
		}
	}
}

func TestResponsesReadContentEncodingLikeChrome(t *testing.T) {
	gzipped := encoded(t, gzipWriter, []byte("chrome"))
	twice := encoded(t, brotliWriter, gzipped)
	layered := []byte("chrome")
	for range 10 {
		layered = encoded(t, gzipWriter, layered)
	}
	ten := strings.Repeat("gzip, ", 9) + "gzip"
	for _, test := range []struct {
		name       string
		values     []string
		body, want []byte
	}{
		{"x-gzip", []string{"X-Gzip"}, gzipped, []byte("chrome")},
		{"a list", []string{" GZIP,\tbr "}, twice, []byte("chrome")},
		{"two lines", []string{"gzip", "br"}, twice, []byte("chrome")},
		{"ten encodings", []string{ten}, layered, []byte("chrome")},
		{"no Content-Encoding", nil, gzipped, gzipped},
		{"identity", []string{"gzip", "identity"}, gzipped, gzipped},
		{"an empty value", []string{"gzip,,br"}, twice, twice},
	} {
		sent := http.Header{"Content-Encoding": test.values, "Content-Length": {fmt.Sprint(len(test.body))}}
		response := &http.Response{Header: sent.Clone(), ContentLength: int64(len(test.body)), Body: io.NopCloser(bytes.NewReader(test.body))}
		if err := decompressResponse(response); err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		got, err := io.ReadAll(response.Body)
		if err != nil || !bytes.Equal(got, test.want) {
			t.Fatalf("%s: read %q, %v; want %q", test.name, got, err, test.want)
		}
		if bytes.Equal(test.want, test.body) {
			if !reflect.DeepEqual(response.Header, sent) || response.ContentLength != int64(len(test.body)) {
				t.Fatalf("%s: passed through with headers %v and length %d; want them as sent", test.name, response.Header, response.ContentLength)
			}
		} else if len(response.Header) != 0 || response.ContentLength != -1 {
			t.Fatalf("%s: decoded with headers %v and length %d; want Content-Encoding and Content-Length removed", test.name, response.Header, response.ContentLength)
		}
	}
}

func TestElevenEncodingsFailEveryResponseChromeDecodes(t *testing.T) {
	eleven := strings.Repeat("gzip, ", 10) + "gzip"
	for _, test := range []struct {
		status   int
		method   string
		location []string
		fails    bool
	}{
		// Chrome follows these before it sets up decoding.
		{http.StatusMovedPermanently, http.MethodGet, []string{"/"}, false},
		{http.StatusFound, http.MethodGet, []string{"/"}, false},
		{http.StatusSeeOther, http.MethodGet, []string{"/"}, false},
		{http.StatusTemporaryRedirect, http.MethodGet, []string{"/"}, false},
		{http.StatusPermanentRedirect, http.MethodGet, []string{"/"}, false},
		{http.StatusMultipleChoices, http.MethodGet, []string{"/"}, true},
		{http.StatusFound, http.MethodGet, nil, true},
		{http.StatusFound, http.MethodGet, []string{""}, true},
		{http.StatusOK, http.MethodGet, nil, true},
		{http.StatusOK, http.MethodHead, nil, true},
		{http.StatusNoContent, http.MethodGet, nil, true},
		{http.StatusNotModified, http.MethodGet, nil, true},
	} {
		response := &http.Response{
			StatusCode: test.status,
			Request:    &http.Request{Method: test.method},
			Header:     http.Header{"Content-Encoding": {eleven}, "Location": test.location},
			Body:       io.NopCloser(strings.NewReader("sent")),
		}
		if err := decompressResponse(response); (err != nil) != test.fails {
			t.Fatalf("a %d response to %s with Location %q: %v; want failing %t", test.status, test.method, test.location, err, test.fails)
		}
		if got, _ := io.ReadAll(response.Body); !test.fails && (string(got) != "sent" || response.Header.Get("Content-Encoding") != eleven) {
			t.Fatalf("a followed %d read %q with Content-Encoding %q; want both as sent", test.status, got, response.Header.Get("Content-Encoding"))
		}
	}
	redirect := &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Content-Encoding": {"gzip"}, "Location": {"/"}}, Body: io.NopCloser(bytes.NewReader(encoded(t, gzipWriter, []byte("chrome"))))}
	decompressResponse(redirect)
	if got, err := io.ReadAll(redirect.Body); err != nil || string(got) != "chrome" {
		t.Fatalf("a redirect nothing follows read %q, %v; want it decoded", got, err)
	}
}

func TestAZlibErrorAfterOutputIsNotReplayedAsRawDeflate(t *testing.T) {
	body := encoded(t, zlibWriter, []byte("chrome"))
	body[len(body)-1] ^= 1
	got, err := io.ReadAll(decodedResponse("deflate", body).Body)
	if !errors.Is(err, zlib.ErrChecksum) {
		t.Fatalf("a zlib body with a bad checksum read %q, %v; want %v", got, err, zlib.ErrChecksum)
	}
}

func TestABodyThatFailsToDecodeKeepsFailing(t *testing.T) {
	body := decodedResponse("gzip", []byte("plain text")).Body
	for range 2 {
		if _, err := body.Read(make([]byte, 1)); err == nil || err == io.EOF {
			t.Fatalf("a body that is not gzip read with %v; want a decoding error on every read", err)
		}
	}
}

func TestAPartlyReadZstdBodyRunsNoGoroutine(t *testing.T) {
	goroutines := runtime.NumGoroutine()
	// More blocks than an async decoder keeps in flight, so one would stay blocked.
	body := decodedResponse("zstd", encoded(t, zstdWriter, bytes.Repeat([]byte("chrome "), 1<<20))).Body
	if _, err := body.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if runtime.NumGoroutine() > goroutines {
		t.Fatal("a zstd decoder runs goroutines, and closing the body does not stop them")
	}
}

func TestZstdRefusesAWindowAboveChromesLimit(t *testing.T) {
	// A body of one block would get a window sized to it instead.
	body := make([]byte, 1<<20)
	for window, allowed := range map[int]bool{1 << 23: true, 1 << 24: false} {
		response := decodedResponse("zstd", encoded(t, func(w io.Writer) (io.WriteCloser, error) {
			return zstd.NewWriter(w, zstd.WithWindowSize(window))
		}, body))
		_, err := io.ReadAll(response.Body)
		if allowed && err != nil {
			t.Fatalf("a %d byte window failed: %v; chrome allows up to 8 MB", window, err)
		}
		if !allowed && err == nil {
			t.Fatalf("a %d byte window decoded; chrome refuses a window above 8 MB", window)
		}
	}
}

func specSignatureAlgorithms(t *testing.T, profile Profile, alpn helloALPN) []utls.SignatureScheme {
	t.Helper()
	spec, err := profile.clientHelloSpec(alpn, false)
	if err != nil {
		t.Fatalf("clientHelloSpec: %v", err)
	}
	for _, extension := range spec.Extensions {
		if signatureAlgorithms, ok := extension.(*utls.SignatureAlgorithmsExtension); ok {
			return signatureAlgorithms.SupportedSignatureAlgorithms
		}
	}
	t.Fatal("no signature algorithms extension in the spec")

	return nil
}

func TestSignatureAlgorithmGREASEIsDrawnPerConnection(t *testing.T) {
	seen := map[uint16]bool{}
	for range 64 {
		value := uint16(specSignatureAlgorithms(t, ChromeWindows, alpnProfile)[0])
		if !isGREASE(value) {
			t.Fatalf("leading signature algorithm %#04x is not a GREASE value", value)
		}
		seen[value] = true
	}
	if len(seen) < 4 {
		t.Fatalf("64 hellos drew %d GREASE values, BoringSSL draws one per handshake", len(seen))
	}
}

func TestNonChromeParrotKeepsItsOwnSignatureAlgorithms(t *testing.T) {
	firefox := ChromeWindows.WithClientHelloID(utls.HelloFirefox_120)
	for _, algorithm := range specSignatureAlgorithms(t, firefox, alpnProfile) {
		if slices.Contains(chromePostQuantumSignatureAlgorithms, algorithm) {
			t.Fatalf("firefox parrot carries the chrome signature algorithm %#04x", algorithm)
		}
	}
}

func TestSignatureAlgorithmsAreNotDuplicated(t *testing.T) {
	spec, err := ChromeWindows.clientHelloSpec(alpnProfile, false)
	if err != nil {
		t.Fatalf("clientHelloSpec: %v", err)
	}
	applyChromeSignatureAlgorithms(spec)

	var got []utls.SignatureScheme
	for _, extension := range spec.Extensions {
		if signatureAlgorithms, ok := extension.(*utls.SignatureAlgorithmsExtension); ok {
			got = signatureAlgorithms.SupportedSignatureAlgorithms
		}
	}
	greased := 0
	for _, algorithm := range got {
		if isGREASE(uint16(algorithm)) {
			greased++
		}
	}
	if greased != 1 {
		t.Fatalf("%d GREASE values after a second apply", greased)
	}
	for _, algorithm := range chromePostQuantumSignatureAlgorithms {
		if slices.Contains(got[4:], algorithm) {
			t.Fatalf("%#04x appears twice after a second apply", uint16(algorithm))
		}
	}
}

func extensionName(extension utls.TLSExtension) string {
	if generic, ok := extension.(*utls.GenericExtension); ok {
		return fmt.Sprintf("%T/%#04x", extension, generic.Id)
	}

	return fmt.Sprintf("%T", extension)
}

func assertUniformPermutation(t *testing.T, name string, runs int, spec func() *utls.ClientHelloSpec) {
	t.Helper()
	counts := map[string]map[int]int{}
	movable := 0
	for range runs {
		extensions := spec().Extensions
		movable = 0
		for index, extension := range extensions {
			if _, ok := extension.(*utls.UtlsGREASEExtension); ok {
				continue
			}
			movable++
			if counts[extensionName(extension)] == nil {
				counts[extensionName(extension)] = map[int]int{}
			}
			counts[extensionName(extension)][index]++
		}
	}
	expected := 1 / float64(movable)
	tolerance := 6 * math.Sqrt(expected*(1-expected)/float64(runs))
	for extension, slots := range counts {
		for slot, count := range slots {
			if frequency := float64(count) / float64(runs); math.Abs(frequency-expected) > tolerance {
				t.Fatalf("%s: %s sits in slot %d with frequency %.3f, a uniform permutation of %d gives %.3f", name, extension, slot, frequency, movable, expected)
			}
		}
	}
}

func TestChromeExtensionsArePermutedUniformly(t *testing.T) {
	assertUniformPermutation(t, "tcp", 20000, func() *utls.ClientHelloSpec {
		spec := tcpHelloSpec(t)
		last := len(spec.Extensions) - 1
		if _, ok := spec.Extensions[0].(*utls.UtlsGREASEExtension); !ok {
			t.Fatal("the hello no longer opens with GREASE")
		}
		if _, ok := spec.Extensions[last].(*utls.UtlsGREASEExtension); !ok {
			t.Fatal("the hello no longer closes with GREASE")
		}
		return spec
	})
	assertUniformPermutation(t, "quic", 20000, func() *utls.ClientHelloSpec {
		return ChromeWindows.quicClientHelloSpec(QUICHTTP3, []string{"h3"})
	})
}

func dialWithOptions(t *testing.T, address string, options TLSOptions, sessionCache utls.ClientSessionCache) []byte {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	captured := make(chan []byte, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			captured <- nil
			return
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buffer := make([]byte, 4096)
		if _, readErr := io.ReadFull(conn, buffer[:5]); readErr != nil {
			captured <- nil
			return
		}
		length := int(buffer[3])<<8 | int(buffer[4])
		if length > len(buffer)-5 {
			captured <- nil
			return
		}
		if _, readErr := io.ReadFull(conn, buffer[5:5+length]); readErr != nil {
			captured <- nil
			return
		}
		captured <- buffer[:5+length]
	}()

	if options.DialContext == nil {
		options.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := ChromeWindows.dialTLS(ctx, "tcp", address, nil, alpnProfile, sessionCache, options)
	if err == nil {
		conn.Close()
	}

	select {
	case hello := <-captured:
		if hello == nil {
			t.Fatal("nothing captured")
		}
		return hello
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the client hello")
		return nil
	}
}

func TestDialContextReceivesTheOriginalAddress(t *testing.T) {
	var seen string
	options := TLSOptions{
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			seen = address
			return nil, io.EOF
		},
	}
	if _, err := ChromeWindows.dialTLS(context.Background(), "tcp", "example.com:443", nil, alpnProfile, nil, options); err == nil {
		t.Fatal("dial error must surface")
	}
	if seen != "example.com:443" {
		t.Fatalf("dial callback got %q, want the original address so sni stays right", seen)
	}
}

func TestServerNameOverrideReachesTheClientHello(t *testing.T) {
	hello := dialWithOptions(t, "10.0.0.1:443", TLSOptions{ServerName: "example.com"}, nil)
	if !bytes.Contains(hello, []byte("example.com")) {
		t.Fatal("server name override missing from the client hello")
	}

	fromAddress := dialWithOptions(t, "example.com:443", TLSOptions{}, nil)
	if !bytes.Contains(fromAddress, []byte("example.com")) {
		t.Fatal("server name should fall back to the dialled address")
	}
}

func TestWebSocketDialerIgnoresTheEnvironmentProxy(t *testing.T) {
	dialer := ChromeWindows.WebSocketDialer(TLSOptions{})
	if dialer.Proxy != nil {
		t.Fatal("egress must come from TLSOptions.DialContext, not from HTTPS_PROXY")
	}
}

func countingTLSServer(t *testing.T, http2Enabled bool, handler http.HandlerFunc) (string, *atomic.Int64) {
	t.Helper()

	var connections atomic.Int64
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = http2Enabled
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	return strings.TrimPrefix(server.URL, "https://"), &connections
}

func pooledClient(address string) *http.Client {
	return &http.Client{Transport: ChromeWindows.Transport(TLSOptions{
		InsecureSkipVerify: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
	})}
}

func drainRequests(t *testing.T, client *http.Client, count int) {
	t.Helper()

	for attempt := 0; attempt < count; attempt++ {
		response, err := client.Get("https://example.com/")
		if err != nil {
			t.Fatalf("request %d: %v", attempt, err)
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
	}
}

func TestTransportReusesOneHTTP1Connection(t *testing.T) {
	address, connections := countingTLSServer(t, false, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "ok")
	})

	drainRequests(t, pooledClient(address), 5)

	if got := connections.Load(); got != 1 {
		t.Fatalf("opened %d connections for 5 requests, chrome keeps one for 300s", got)
	}
}

func TestTransportReusesOneHTTP2Connection(t *testing.T) {
	address, connections := countingTLSServer(t, true, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "ok")
	})

	drainRequests(t, pooledClient(address), 5)

	if got := connections.Load(); got != 1 {
		t.Fatalf("opened %d connections for 5 requests, h2 multiplexes over one", got)
	}
}

func TestTransportDoesNotPoolAConnectionTheServerClosed(t *testing.T) {
	address, connections := countingTLSServer(t, false, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "close")
		io.WriteString(w, "ok")
	})

	drainRequests(t, pooledClient(address), 3)

	if got := connections.Load(); got != 3 {
		t.Fatalf("opened %d connections, a Connection: close response must not be pooled", got)
	}
}

func TestTransportFailsAResponseWithMoreEncodingsThanChromeDecodes(t *testing.T) {
	address, connections := countingTLSServer(t, false, func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/eleven" {
			w.Header().Set("Content-Encoding", strings.Repeat("gzip, ", 10)+"gzip")
		}
	})

	client := pooledClient(address)
	request, err := http.NewRequest(http.MethodGet, "https://example.com/eleven", nil)
	if err != nil {
		t.Fatal(err)
	}
	if response, err := client.Transport.RoundTrip(request); response != nil || err == nil {
		t.Fatalf("eleven content encodings returned a response %t and error %v; chrome fails the request", response != nil, err)
	}
	drainRequests(t, client, 1)
	if got := connections.Load(); got != 1 {
		t.Fatalf("opened %d connections, the failed response must release its connection", got)
	}
}

func TestAResponseWithoutABodyKeepsItsHeaders(t *testing.T) {
	for _, http2Enabled := range []bool{false, true} {
		address, _ := countingTLSServer(t, http2Enabled, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Length", "100")
		})
		response, err := pooledClient(address).Head("https://example.com/")
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.Header.Get("Content-Encoding") != "gzip" || response.ContentLength != 100 {
			t.Fatalf("a HEAD response over %s kept Content-Encoding %q and length %d; want gzip and 100",
				response.Proto, response.Header.Get("Content-Encoding"), response.ContentLength)
		}
	}
	for _, status := range []int{http.StatusNoContent, http.StatusNotModified} {
		response := &http.Response{StatusCode: status, Header: http.Header{"Content-Encoding": {"gzip"}}, Body: http.NoBody}
		if err := decompressResponse(response); err != nil || response.Header.Get("Content-Encoding") != "gzip" {
			t.Fatalf("a %d response: %v, Content-Encoding %q; want it kept", status, err, response.Header.Get("Content-Encoding"))
		}
	}
}

func TestCloseIdleConnectionsDropsThePool(t *testing.T) {
	address, connections := countingTLSServer(t, false, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "ok")
	})

	client := pooledClient(address)
	drainRequests(t, client, 2)
	client.CloseIdleConnections()
	drainRequests(t, client, 2)

	if got := connections.Load(); got != 2 {
		t.Fatalf("opened %d connections, want 1 before and 1 after the pool was dropped", got)
	}
}

func TestTransportReturnsAPoolTheCallerOwns(t *testing.T) {
	first := ChromeWindows.Transport(TLSOptions{})
	second := ChromeWindows.Transport(TLSOptions{})
	if first == second {
		t.Fatal("Transport returned the same round tripper twice, each call must own its pool")
	}

	shared := ChromeWindows.HTTPClient().Transport
	if shared == first || shared == second {
		t.Fatal("HTTPClient handed back a transport built by Transport, the shared pool must stay separate")
	}
}

func TestHTTPClientSharesOnePoolPerProfile(t *testing.T) {
	first := ChromeWindows.HTTPClient()
	second := ChromeWindows.HTTPClient()
	if first.Transport != second.Transport {
		t.Fatal("a client built per request must still reuse the pool")
	}

	other := ChromeWindows.WithName("other").HTTPClient()
	if other.Transport == first.Transport {
		t.Fatal("distinct profiles must not share a pool")
	}

	if ChromeWindows.Transport(TLSOptions{}) == ChromeWindows.Transport(TLSOptions{}) {
		t.Fatal("Transport returns a pool the caller owns, it must not be shared")
	}
}

func TestWebSocketDialerOffersHTTP11Only(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	offered := make(chan []string, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			offered <- nil
			return
		}
		defer conn.Close()
		tls.Server(conn, &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			offered <- hello.SupportedProtos
			return nil, io.EOF
		}}).Handshake()
	}()

	dialer := ChromeWindows.WebSocketDialer(TLSOptions{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
	}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if conn, err := dialer.NetDialTLSContext(ctx, "tcp", "example.com:443"); err == nil {
		conn.Close()
	}
	if got := <-offered; !slices.Equal(got, []string{"http/1.1"}) {
		t.Fatalf("the websocket hello offers alpn %v, want http/1.1 only", got)
	}
}

func TestWebSocketSpecDropsApplicationSettings(t *testing.T) {
	spec, err := ChromeWindows.clientHelloSpec(alpnHTTP11, false)
	if err != nil {
		t.Fatalf("clientHelloSpec: %v", err)
	}
	for _, extension := range spec.Extensions {
		switch typed := extension.(type) {
		case *utls.ApplicationSettingsExtension, *utls.ApplicationSettingsExtensionNew:
			t.Fatal("application settings must not be offered without h2")
		case *utls.ALPNExtension:
			if !slices.Equal(typed.AlpnProtocols, []string{"http/1.1"}) {
				t.Fatalf("alpn = %v, want http/1.1 only", typed.AlpnProtocols)
			}
		}
	}
}

func TestTransportResumesTheTLSSessionOnANewConnection(t *testing.T) {
	var mutex sync.Mutex
	var resumed []bool
	var versions []uint16
	address, _ := countingTLSServer(t, false, func(_ http.ResponseWriter, request *http.Request) {
		mutex.Lock()
		resumed = append(resumed, request.TLS.DidResume)
		versions = append(versions, request.TLS.Version)
		mutex.Unlock()
	})

	transport := ChromeWindows.Transport(TLSOptions{
		InsecureSkipVerify: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
	})
	client := &http.Client{Transport: transport}
	drainRequests(t, client, 1)
	transport.(*chromeRoundTripper).CloseIdleConnections()
	drainRequests(t, client, 1)

	mutex.Lock()
	defer mutex.Unlock()

	if len(resumed) != 2 {
		t.Fatalf("the server handled %d requests, want 2", len(resumed))
	}
	if versions[1] != tls.VersionTLS13 {
		t.Fatalf("the second connection negotiated 0x%04x, the resumed chrome ja4 is a 1.3 pre_shared_key handshake", versions[1])
	}
	if resumed[0] {
		t.Fatal("the first connection resumed, so the fixture proves nothing")
	}
	if !resumed[1] {
		t.Fatal("the second connection ran a full handshake; chrome resumes and emits a second ja4 carrying pre_shared_key, and without a session cache we never produce that variant")
	}
}

func clientHelloExtensionTypes(t *testing.T, record []byte) []uint16 {
	t.Helper()

	if len(record) < 5+4+2+32+1 {
		t.Fatalf("captured %d bytes, too short for a client hello", len(record))
	}
	body := record[5+4+2+32:]
	body = body[1+int(body[0]):]
	body = body[2+(int(body[0])<<8|int(body[1])):]
	body = body[1+int(body[0]):]
	body = body[2:]

	types := make([]uint16, 0, 20)
	for len(body) >= 4 {
		length := int(body[2])<<8 | int(body[3])
		if len(body) < 4+length {
			t.Fatalf("extension %d claims %d bytes but %d remain", uint16(body[0])<<8|uint16(body[1]), length, len(body)-4)
		}
		types = append(types, uint16(body[0])<<8|uint16(body[1]))
		body = body[4+length:]
	}

	return types
}

func normalizeGREASE(types []uint16) {
	for index, value := range types {
		if slices.Contains(greaseValues[:], value) {
			types[index] = greaseValues[0]
		}
	}
}

func TestAFreshClientHelloOmitsTheEmptyPreSharedKey(t *testing.T) {
	const preSharedKey = uint16(41)

	withoutCache := dialWithOptions(t, "example.com:443", TLSOptions{}, nil)
	withCache := dialWithOptions(t, "example.com:443", TLSOptions{}, utls.NewLRUClientSessionCache(0))

	offered := clientHelloExtensionTypes(t, withCache)
	if slices.Contains(offered, preSharedKey) {
		t.Fatalf("a fresh client hello offers an empty pre_shared_key, chrome omits it; extensions %v", offered)
	}
	baseline := clientHelloExtensionTypes(t, withoutCache)
	normalizeGREASE(offered)
	normalizeGREASE(baseline)
	slices.Sort(offered)
	slices.Sort(baseline)
	if !slices.Equal(offered, baseline) {
		t.Fatalf("the session cache changed the extension set to %v from %v", offered, baseline)
	}
}

func requestHeaderSeenByServer(t *testing.T, http2Enabled bool, header http.Header) http.Header {
	t.Helper()

	received := make(chan http.Header, 1)
	address, _ := countingTLSServer(t, http2Enabled, func(w http.ResponseWriter, r *http.Request) {
		received <- r.Header.Clone()
		io.WriteString(w, "ok")
	})

	request, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	if err != nil {
		t.Fatalf("cannot build the request: %v", err)
	}
	for name, values := range header {
		request.Header[name] = values
	}
	response, err := pooledClient(address).Do(request)
	if err != nil {
		t.Fatalf("http2=%t request: %v", http2Enabled, err)
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()

	select {
	case seen := <-received:
		return seen
	default:
		t.Fatalf("http2=%t the server never saw the request", http2Enabled)
	}

	return nil
}

func TestARequestWithoutAUserAgentStillSendsChromes(t *testing.T) {
	for _, http2Enabled := range []bool{false, true} {
		got := requestHeaderSeenByServer(t, http2Enabled, nil).Get("User-Agent")
		if got != ChromeWindows.userAgent {
			t.Errorf("http2=%t the server saw user-agent %q, chrome sends %q", http2Enabled, got, ChromeWindows.userAgent)
		}
	}
}

func TestANilUserAgentIsStillSuppressed(t *testing.T) {
	for _, http2Enabled := range []bool{false, true} {
		seen := requestHeaderSeenByServer(t, http2Enabled, http.Header{"User-Agent": nil})
		if values, present := seen["User-Agent"]; present {
			t.Errorf("http2=%t a nil User-Agent reached the server as %v, present-and-empty must suppress it", http2Enabled, values)
		}
	}
}

func TestTheCallerUserAgentSurvivesTheRoundTripper(t *testing.T) {
	const callerUserAgent = "caller/1.0"
	for _, http2Enabled := range []bool{false, true} {
		got := requestHeaderSeenByServer(t, http2Enabled, http.Header{"User-Agent": {callerUserAgent}}).Get("User-Agent")
		if got != callerUserAgent {
			t.Errorf("http2=%t the server saw user-agent %q, the caller set %q", http2Enabled, got, callerUserAgent)
		}
	}
}
