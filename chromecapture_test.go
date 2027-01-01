package headless

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/kulikov0/headless-client/internal/wire"
)

func measuredCapture(t *testing.T) wire.CaptureFixture {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join("testdata", "chromecapture", measuredChromeVersion+".*.json"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("want one capture fixture for chrome %s, found %v; run in stand/: go run ./cmd/wirediff -fingerprint ../testdata/chromecapture/<version>.json -webtransport HOST captures/<capture>...", measuredChromeVersion, matches)
	}
	data, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	var fixture wire.CaptureFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	version := strings.TrimSuffix(filepath.Base(matches[0]), ".json")
	if fields := strings.Fields(fixture.Browser); len(fields) == 0 || fields[len(fields)-1] != version {
		t.Fatalf("%s holds captures of %q; name it after the build its captures record", matches[0], fixture.Browser)
	}

	return fixture
}

// libraryTCPHello reads the first record the dial path writes, so the record
// header is the library's own. A cache that holds a ticket gives the resumed
// hello.
func libraryTCPHello(t *testing.T, cache utls.ClientSessionCache) *wire.Hello {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	connection, err := ChromeWindows.chromeTLSClient(client, "www.example.com", nil, alpnProfile, cache, false)
	if err != nil {
		t.Fatal(err)
	}
	go connection.Handshake()
	server.SetReadDeadline(time.Now().Add(5 * time.Second))
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(header[3])<<8|int(header[4]))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatal(err)
	}
	hello, err := wire.ParseHello(append(header, body...))
	if err != nil {
		t.Fatal(err)
	}

	return hello
}

func libraryQUICPrints(t *testing.T, transport QUICTransport, count int) []wire.Print {
	t.Helper()
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	buffer := make([]byte, 65536)
	var prints []wire.Print
	for len(prints) < count {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			ChromeWindows.DialQUIC(ctx, listener.LocalAddr().String(), QUICOptions{Transport: transport, ServerName: "www.example.com"})
		}()
		assembler := wire.NewAssembler()
		var hello *wire.Hello
		for hello == nil {
			listener.SetReadDeadline(time.Now().Add(5 * time.Second))
			length, _, err := listener.ReadFrom(buffer)
			if err != nil {
				cancel()
				t.Fatalf("no client Initial: %v", err)
			}
			_, hello = assembler.AssembleQUIC(slices.Clone(buffer[:length]))
		}
		cancel()
		<-done
		if hello.ServerName != "www.example.com" {
			t.Fatalf("the quic hello names %q, QUICOptions.ServerName is www.example.com", hello.ServerName)
		}
		prints = append(prints, hello.Print())
	}

	return prints
}

func assertPrintInCapture(t *testing.T, kind string, capture wire.CaptureFixture, captured []wire.Print, got wire.Print) {
	t.Helper()
	if slices.ContainsFunc(captured, got.Equal) {
		return
	}
	gotParts := strings.Split(got.String(), " ")
	var closest []string
	for _, print := range captured {
		var differing []string
		wantParts := strings.Split(print.String(), " ")
		for _, part := range wantParts {
			if !slices.Contains(gotParts, part) {
				differing = append(differing, "chrome "+part)
			}
		}
		for _, part := range gotParts {
			if !slices.Contains(wantParts, part) {
				differing = append(differing, "library "+part)
			}
		}
		if closest == nil || len(differing) < len(closest) {
			closest = differing
		}
	}
	t.Fatalf("the library's %s hello matches no hello of %s; the closest differs in %q", kind, capture.Browser, closest)
}

// resumingCache completes one handshake with a local TLS 1.3 server and reads
// past it, so the cache holds the ticket the server sent. A failed resumption
// drops the ticket, so each resumed hello needs its own cache.
func resumingCache(t *testing.T) utls.ClientSessionCache {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"www.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		connection.Write([]byte{0})
		io.Copy(io.Discard, connection)
	}()

	raw, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cache := utls.NewLRUClientSessionCache(0)
	connection, err := ChromeWindows.chromeTLSClient(raw, "www.example.com", nil, alpnProfile, cache, true)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(connection, make([]byte, 1)); err != nil {
		t.Fatalf("no handshake with the local server: %v", err)
	}

	return cache
}

func TestTCPHelloMatchesTheChromeCapture(t *testing.T) {
	capture := measuredCapture(t)
	for range 8 {
		assertPrintInCapture(t, "fresh tcp", capture, capture.TLS.Fresh, libraryTCPHello(t, utls.NewLRUClientSessionCache(0)).Print())
	}
	for range 8 {
		print := libraryTCPHello(t, resumingCache(t)).Print()
		if !print.Resumed() {
			t.Fatal("a dial with a ticket in the cache sent no pre_shared_key")
		}
		assertPrintInCapture(t, "resumed tcp", capture, capture.TLS.Resumed, print)
	}
}

// A millisecond age passes four hellos with odds of 1e-12.
func TestResumedTicketAgeCountsWholeSecondsLikeBoringSSL(t *testing.T) {
	line := strings.Join(measuredSource(t).Value("boringssl.ticket_age"), " ")
	if !strings.Contains(line, "1000 * (now.tv_sec - session->time)") {
		t.Fatalf("boringssl.ticket_age reads %q, no longer whole seconds; make boringSSLTime count as it does", line)
	}
	for range 4 {
		cache := resumingCache(t)
		session, ok := cache.Get("www.example.com")
		if !ok {
			t.Fatal("the local handshake left no ticket in the cache")
		}
		session.SetAgeAdd(0)
		if ages := libraryTCPHello(t, cache).PSKTicketAges; len(ages) != 1 || ages[0]%1000 != 0 {
			t.Fatalf("the resumed hello sent ticket ages %v ms, boringssl sends one in whole seconds", ages)
		}
	}
}

var echGREASEPayload = regexp.MustCompile(`(\d+) \* random_size\((\d+) / \d+, (\d+) / \d+\)`)

// boringSSLECHPayloadLengths is the set BoringSSL draws the GREASE ECH payload
// length from, read off the snapshot, plus the AES-128-GCM tag.
func boringSSLECHPayloadLengths(t *testing.T) []int {
	t.Helper()
	line := strings.Join(measuredSource(t).Value("boringssl.ech_grease_payload"), " ")
	match := echGREASEPayload.FindStringSubmatch(line)
	if match == nil {
		t.Fatalf("boringssl.ech_grease_payload %q no longer reads as step * random_size(min / step, max / step)", line)
	}
	step, _ := strconv.Atoi(match[1])
	low, _ := strconv.Atoi(match[2])
	high, _ := strconv.Atoi(match[3])
	var lengths []int
	for length := low; length <= high; length += step {
		lengths = append(lengths, length+16)
	}

	return lengths
}

// Each transport draws its own lengths, so each is checked alone: 64 draws
// from four lengths miss one with probability 4e-8.
func TestECHGREASEPayloadLengthsFollowBoringSSL(t *testing.T) {
	want := boringSSLECHPayloadLengths(t)
	capture := measuredCapture(t)
	var tcp []wire.Print
	for range 64 {
		tcp = append(tcp, libraryTCPHello(t, utls.NewLRUClientSessionCache(0)).Print())
	}
	for _, transport := range []struct {
		name     string
		captured []int
		library  []wire.Print
	}{
		{"tcp", capture.TLS.ECHPayloadLengths, tcp},
		{"http3", capture.QUIC.ECHPayloadLengths, libraryQUICPrints(t, QUICHTTP3, 64)},
	} {
		if len(transport.captured) == 0 || slices.ContainsFunc(transport.captured, func(length int) bool { return !slices.Contains(want, length) }) {
			t.Fatalf("%s drew %s ECH payload lengths %v, boringssl's rule gives %v", capture.Browser, transport.name, transport.captured, want)
		}
		var got []int
		for _, print := range transport.library {
			if !slices.Contains(got, print.ECHPayloadLength) {
				got = append(got, print.ECHPayloadLength)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("64 library %s hellos drew ECH payload lengths %v, boringssl draws from %v", transport.name, got, want)
		}
	}
}

func assertQUICHellosInCapture(t *testing.T, kind string, transport QUICTransport, capture wire.CaptureFixture, captured wire.HelloPrints) {
	t.Helper()
	if len(captured.Fresh) == 0 {
		t.Fatalf("the fixture holds no %s hello of %s; write it again with wirediff -fingerprint (see stand/README.md)", kind, capture.Browser)
	}
	layouts := map[string]bool{}
	for _, print := range libraryQUICPrints(t, transport, 24) {
		assertPrintInCapture(t, kind, capture, captured.Fresh, print)
		layouts[print.VersionInformation] = true
	}
	got := make([]string, 0, len(layouts))
	for layout := range layouts {
		got = append(got, layout)
	}
	slices.Sort(got)
	if !slices.Equal(got, captured.VersionLayouts) {
		t.Fatalf("24 %s hellos carried version_information layouts %q, %s shows %q", kind, got, capture.Browser, captured.VersionLayouts)
	}
}

func TestHTTP3HelloMatchesTheChromeCapture(t *testing.T) {
	capture := measuredCapture(t)
	assertQUICHellosInCapture(t, "http3", QUICHTTP3, capture, capture.QUIC)
}

func TestWebTransportHelloMatchesTheChromeCapture(t *testing.T) {
	capture := measuredCapture(t)
	assertQUICHellosInCapture(t, "webtransport", QUICWebTransport, capture, capture.WebTransport)
}
