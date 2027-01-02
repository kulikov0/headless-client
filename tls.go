package headless

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	http1 "github.com/kulikov0/headless-client/internal/chromehttp1"
	http2 "github.com/kulikov0/headless-client/internal/chromehttp2"
	"github.com/kulikov0/headless-client/websocket"
	utls "github.com/refraction-networking/utls"
)

var (
	keyLogOnce   sync.Once
	keyLogWriter io.Writer
)

func sharedKeyLog() io.Writer {
	keyLogOnce.Do(func() {
		path := os.Getenv("SSLKEYLOGFILE")
		if path == "" {
			return
		}
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
		if err != nil {
			return
		}
		keyLogWriter = file
	})
	return keyLogWriter
}

func KeyLogWriter() io.Writer {
	return sharedKeyLog()
}

func chromeDialer() *net.Dialer {
	return &net.Dialer{KeepAlive: tcpKeepAliveDisabled}
}

func ChromeDialer() *net.Dialer {
	return chromeDialer()
}

type TLSOptions struct {
	DialContext        func(ctx context.Context, network, address string) (net.Conn, error)
	ServerName         string
	InsecureSkipVerify bool
}

var sharedTransports sync.Map

func (p Profile) HTTPClient() *http.Client {
	return &http.Client{Transport: p.sharedTransport()}
}

func (p Profile) sharedTransport() http.RoundTripper {
	if transport, ok := sharedTransports.Load(p); ok {
		return transport.(http.RoundTripper)
	}
	transport, _ := sharedTransports.LoadOrStore(p, p.Transport(TLSOptions{}))

	return transport.(http.RoundTripper)
}

func (p Profile) Transport(options TLSOptions) http.RoundTripper {
	return &chromeRoundTripper{
		profile:      p,
		keyLog:       sharedKeyLog(),
		options:      options,
		sessionCache: utls.NewLRUClientSessionCache(0),
	}
}

func (p Profile) WebSocketDialer(options TLSOptions) *websocket.Dialer {
	keyLog := sharedKeyLog()
	sessionCache := utls.NewLRUClientSessionCache(0)
	dialer := *websocket.DefaultDialer
	dialer.Proxy = nil
	dialer.NetDialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return p.dialTLS(ctx, network, address, keyLog, alpnHTTP11, sessionCache, options)
	}
	return &dialer
}

var chromePostQuantumSignatureAlgorithms = []utls.SignatureScheme{0x0904, 0x0905, 0x0906}

func isGREASE(value uint16) bool {
	return value&0x0f0f == 0x0a0a && value>>8 == value&0xff
}

func randomIndex(bound int) int {
	index, err := rand.Int(rand.Reader, big.NewInt(int64(bound)))
	if err != nil {
		panic("crypto/rand: " + err.Error())
	}

	return int(index.Int64())
}

func permuteChromeExtensions(extensions []utls.TLSExtension) []utls.TLSExtension {
	var movable []int
	for index, extension := range extensions {
		switch extension.(type) {
		case *utls.UtlsGREASEExtension, *utls.UtlsPaddingExtension, utls.PreSharedKeyExtension:
			continue
		}
		movable = append(movable, index)
	}
	permuted := slices.Clone(extensions)
	for last := len(movable) - 1; last > 0; last-- {
		other := randomIndex(last + 1)
		permuted[movable[last]], permuted[movable[other]] = permuted[movable[other]], permuted[movable[last]]
	}

	return permuted
}

func boringSSLGREASEValue() uint16 {
	var seed [1]byte
	rand.Read(seed[:])
	value := uint16(seed[0]&0xf0 | 0x0a)

	return value<<8 | value
}

func applyChromeSignatureAlgorithms(spec *utls.ClientHelloSpec) {
	for _, extension := range spec.Extensions {
		signatureAlgorithms, ok := extension.(*utls.SignatureAlgorithmsExtension)
		if !ok {
			continue
		}
		merged := []utls.SignatureScheme{utls.SignatureScheme(boringSSLGREASEValue())}
		merged = append(merged, chromePostQuantumSignatureAlgorithms...)
		for _, algorithm := range signatureAlgorithms.SupportedSignatureAlgorithms {
			if !isGREASE(uint16(algorithm)) && !slices.Contains(chromePostQuantumSignatureAlgorithms, algorithm) {
				merged = append(merged, algorithm)
			}
		}
		signatureAlgorithms.SupportedSignatureAlgorithms = merged
	}
}

// helloALPN is the ALPN a TCP hello offers.
type helloALPN int

const (
	// alpnProfile is the profile's list, with ALPS.
	alpnProfile helloALPN = iota
	// alpnHTTP11 is http/1.1 alone, without ALPS, for a WebSocket.
	alpnHTTP11
)

func (p Profile) clientHelloSpec(alpn helloALPN, resumable bool) (*utls.ClientHelloSpec, error) {
	spec, err := utls.UTLSIdToSpec(p.ClientHelloID())
	if err != nil {
		return nil, err
	}
	if p.ClientHelloID().Client == utls.HelloChrome_Auto.Client {
		applyChromeSignatureAlgorithms(&spec)
		spec.Extensions = permuteChromeExtensions(insertBeforeTrailingGREASE(spec.Extensions, chromeTrustAnchorsExtension()))
	}
	if alpn == alpnHTTP11 {
		filtered := spec.Extensions[:0]
		for _, extension := range spec.Extensions {
			switch typed := extension.(type) {
			case *utls.ALPNExtension:
				typed.AlpnProtocols = []string{"http/1.1"}
			case *utls.ApplicationSettingsExtension, *utls.ApplicationSettingsExtensionNew:
				continue
			}
			filtered = append(filtered, extension)
		}
		spec.Extensions = filtered
	}
	if resumable {
		appendPreSharedKeyExtension(&spec)
	}

	return &spec, nil
}

func appendPreSharedKeyExtension(spec *utls.ClientHelloSpec) {
	for _, extension := range spec.Extensions {
		if _, ok := extension.(utls.PreSharedKeyExtension); ok {
			return
		}
	}
	spec.Extensions = append(spec.Extensions, &utls.UtlsPreSharedKeyExtension{})
}

func (p Profile) chromeTLSClient(rawConn net.Conn, serverName string, keyLog io.Writer, alpn helloALPN, sessionCache utls.ClientSessionCache, insecureSkipVerify bool) (*utls.UConn, error) {
	config := chromeTLSConfig(serverName, insecureSkipVerify, keyLog)
	config.ClientSessionCache = sessionCache
	config.OmitEmptyPsk = true
	spec, err := p.clientHelloSpec(alpn, sessionCache != nil)
	if err != nil {
		return nil, err
	}
	uConn := utls.UClient(rawConn, config, utls.HelloCustom)
	if err := uConn.ApplyPreset(spec); err != nil {
		return nil, err
	}

	return uConn, nil
}

func (p Profile) dialTLS(ctx context.Context, network, address string, keyLog io.Writer, alpn helloALPN, sessionCache utls.ClientSessionCache, options TLSOptions) (net.Conn, error) {
	dialContext := options.DialContext
	if dialContext == nil {
		dialContext = chromeDialer().DialContext
	}
	rawConn, err := dialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	serverName := options.ServerName
	if serverName == "" {
		host, _, splitErr := net.SplitHostPort(address)
		if splitErr != nil {
			host = address
		}
		serverName = host
	}
	uConn, err := p.chromeTLSClient(rawConn, serverName, keyLog, alpn, sessionCache, options.InsecureSkipVerify)
	if err != nil {
		rawConn.Close()
		return nil, err
	}

	if err := uConn.HandshakeContext(ctx); err != nil {
		rawConn.Close()
		return nil, err
	}
	return uConn, nil
}

const (
	chromeMaxIdleConnectionsPerHost = 6
	chromeIdleConnectionTimeout     = 300 * time.Second
	tcpKeepAliveDisabled            = -1
)

type idleConnection struct {
	connection *http1.Conn
	expiresAt  time.Time
}

type chromeRoundTripper struct {
	profile        Profile
	keyLog         io.Writer
	options        TLSOptions
	sessionCache   utls.ClientSessionCache
	http2Transport http2.Transport

	mu               sync.Mutex
	idleConnections  map[string][]idleConnection
	http2Connections map[string]*http2.ClientConn
}

func (t *chromeRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Header.Get("Accept-Encoding") == "" {
		request.Header.Set("Accept-Encoding", chromeAcceptEncoding)
	}
	if _, present := request.Header["User-Agent"]; !present {
		request.Header.Set("User-Agent", t.profile.userAgent)
	}
	if _, present := request.Header["Sec-Fetch-Site"]; present {
		request.Header.Set("Sec-Fetch-Site", secFetchSiteForRequest(request).String())
	}

	port := request.URL.Port()
	if port == "" {
		port = "443"
	}
	address := net.JoinHostPort(request.URL.Hostname(), port)

	response, reused, err := t.roundTripOnIdle(request, address)
	if err != nil && reused {
		replay, replayable := replayableRequest(request)
		if !replayable {
			return nil, err
		}
		request = replay
		response, err = nil, nil
	}
	if response == nil && err == nil {
		response, err = t.roundTripOnNew(request, address)
	}
	if err != nil {
		return nil, err
	}

	if err := decompressResponse(response); err != nil {
		response.Body.Close()
		return nil, err
	}
	return response, nil
}

func (t *chromeRoundTripper) roundTripOnIdle(request *http.Request, address string) (*http.Response, bool, error) {
	t.mu.Lock()
	clientConn := t.http2Connections[address]
	if clientConn != nil && !clientConn.CanTakeNewRequest() {
		delete(t.http2Connections, address)
		clientConn = nil
	}
	t.mu.Unlock()
	if clientConn != nil {
		response, err := clientConn.RoundTrip(request)
		return response, true, err
	}

	connection := t.takeIdle(address)
	if connection == nil {
		return nil, false, nil
	}
	response, err := connection.RoundTrip(request)
	if err != nil {
		connection.Close()
	}

	return response, true, err
}

func (t *chromeRoundTripper) roundTripOnNew(request *http.Request, address string) (*http.Response, error) {
	uConn, err := t.profile.dialTLS(request.Context(), "tcp", address, t.keyLog, alpnProfile, t.sessionCache, t.options)
	if err != nil {
		return nil, err
	}

	if uConn.(*utls.UConn).ConnectionState().NegotiatedProtocol == http2.NextProtoTLS {
		clientConn, connErr := t.http2Transport.NewClientConn(uConn)
		if connErr != nil {
			uConn.Close()
			return nil, connErr
		}
		t.mu.Lock()
		if t.http2Connections == nil {
			t.http2Connections = map[string]*http2.ClientConn{}
		}
		t.http2Connections[address] = clientConn
		t.mu.Unlock()

		return clientConn.RoundTrip(request)
	}

	connection := http1.NewConn(uConn)
	connection.SetIdleHandler(func(idle *http1.Conn) { t.putIdle(address, idle) })
	response, err := connection.RoundTrip(request)
	if err != nil {
		connection.Close()
		return nil, err
	}

	return response, nil
}

func (t *chromeRoundTripper) takeIdle(address string) *http1.Conn {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := time.Now()
	for len(t.idleConnections[address]) > 0 {
		pool := t.idleConnections[address]
		last := pool[len(pool)-1]
		t.idleConnections[address] = pool[:len(pool)-1]
		if now.Before(last.expiresAt) && last.connection.Reusable() {
			return last.connection
		}
		last.connection.Close()
	}

	return nil
}

func (t *chromeRoundTripper) putIdle(address string, connection *http1.Conn) {
	if !connection.Reusable() {
		connection.Close()
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if t.idleConnections == nil {
		t.idleConnections = map[string][]idleConnection{}
	}
	if len(t.idleConnections[address]) >= chromeMaxIdleConnectionsPerHost {
		connection.Close()
		return
	}
	t.idleConnections[address] = append(t.idleConnections[address], idleConnection{
		connection: connection,
		expiresAt:  time.Now().Add(chromeIdleConnectionTimeout),
	})
}

func (t *chromeRoundTripper) CloseIdleConnections() {
	t.mu.Lock()
	idle := t.idleConnections
	clientConns := t.http2Connections
	t.idleConnections = nil
	t.http2Connections = nil
	t.mu.Unlock()

	for _, pool := range idle {
		for _, entry := range pool {
			entry.connection.Close()
		}
	}
	for _, clientConn := range clientConns {
		clientConn.Close()
	}
}

func replayableRequest(request *http.Request) (*http.Request, bool) {
	if request.Body == nil || request.Body == http.NoBody {
		return request, true
	}
	if request.GetBody == nil {
		return nil, false
	}
	body, err := request.GetBody()
	if err != nil {
		return nil, false
	}
	replay := request.Clone(request.Context())
	replay.Body = body

	return replay, true
}

const (
	// maxContentEncodings is kMaxNestedSourceStreamDepth in url_request_http_job.cc.
	maxContentEncodings     = 10
	maxZlibHeaderSniffBytes = 1000
)

type contentEncoding struct {
	name      string
	newReader func(io.Reader) (io.Reader, error)
}

// wrappedBody builds the decoder on the first read, so a body its decoder
// refuses fails to read and an empty one reads as empty. No decoder needs
// closing, so Close, which may run during a Read, closes only the source.
type wrappedBody struct {
	newReader    func(io.Reader) (io.Reader, error)
	decompressor io.Reader
	source       io.ReadCloser
	err          error
}

// brotliReader ignores bytes after the brotli stream, as Chrome does;
// andybalholm/brotli reports them as excessive input.
type brotliReader struct {
	reader *brotli.Reader
}

// sniffedDeflate reads a zlib stream and, when zlib fails before it outputs a
// byte or takes maxZlibHeaderSniffBytes, replays the input as raw deflate, as
// Chrome's GzipSourceStream does. Chrome replays behind a zlib header, so 4
// bytes after the last block must be its Adler-32; here they are ignored.
type sniffedDeflate struct {
	input  deflateInput
	reader io.Reader
}

// deflateInput keeps the bytes zlib takes while the body may still be raw
// deflate.
type deflateInput struct {
	source   *bufio.Reader
	taken    []byte
	sniffing bool
}

var chromeContentEncodings = []contentEncoding{
	{"gzip", func(source io.Reader) (io.Reader, error) {
		reader, err := gzip.NewReader(source)
		if err != nil {
			return nil, err
		}
		// Chrome ignores what follows the first member.
		reader.Multistream(false)

		return reader, nil
	}},
	{"deflate", func(source io.Reader) (io.Reader, error) {
		return &sniffedDeflate{input: deflateInput{source: bufio.NewReader(source), sniffing: true}}, nil
	}},
	{"br", func(source io.Reader) (io.Reader, error) {
		return &brotliReader{reader: brotli.NewReader(source)}, nil
	}},
	{"zstd", func(source io.Reader) (io.Reader, error) {
		// Chrome refuses a window above 8 MB (window_log_max in zstd_source_stream.cc).
		// With concurrency 1 the decoder runs no goroutines, so it needs no Close.
		reader, err := zstd.NewReader(source, zstd.WithDecoderMaxWindow(1<<23), zstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, err
		}

		return reader, nil
	}},
}

var chromeAcceptEncoding = func() string {
	names := make([]string, len(chromeContentEncodings))
	for index, encoding := range chromeContentEncodings {
		names[index] = encoding.name
	}

	return strings.Join(names, ", ")
}()

func decompressResponse(response *http.Response) error {
	if response == nil || response.Body == nil {
		return nil
	}
	var newReaders []func(io.Reader) (io.Reader, error)
	for _, value := range response.Header.Values("Content-Encoding") {
		for name := range strings.SplitSeq(value, ",") {
			name = strings.ToLower(strings.Trim(name, " \t"))
			if name == "x-gzip" {
				name = "gzip"
			}
			index := slices.IndexFunc(chromeContentEncodings, func(encoding contentEncoding) bool {
				return encoding.name == name
			})
			// Chrome passes the body through when one encoding is unknown or empty.
			if index < 0 {
				return nil
			}
			newReaders = append(newReaders, chromeContentEncodings[index].newReader)
		}
	}
	if len(newReaders) == 0 {
		return nil
	}
	if len(newReaders) > maxContentEncodings {
		switch response.StatusCode {
		case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
			// Chrome follows a redirect before it sets up decoding.
			if response.Header.Get("Location") != "" {
				return nil
			}
		}
		return errors.New("headless: more content encodings than chrome decodes")
	}
	// No body to decode, so the headers stay as sent.
	if response.StatusCode == http.StatusNoContent || response.StatusCode == http.StatusNotModified ||
		response.Request != nil && response.Request.Method == http.MethodHead {
		return nil
	}
	for _, newReader := range slices.Backward(newReaders) {
		response.Body = &wrappedBody{newReader: newReader, source: response.Body}
	}
	response.Header.Del("Content-Encoding")
	response.Header.Del("Content-Length")
	response.ContentLength = -1

	return nil
}

func (w *wrappedBody) Read(p []byte) (int, error) {
	if w.decompressor == nil {
		if w.err == nil {
			source := bufio.NewReader(w.source)
			// brotli reports an empty body as truncated; Chrome decodes it to nothing.
			if _, w.err = source.Peek(1); w.err == nil {
				w.decompressor, w.err = w.newReader(source)
			}
		}
		if w.err != nil {
			return 0, w.err
		}
	}

	return w.decompressor.Read(p)
}

func (w *wrappedBody) Close() error {
	return w.source.Close()
}

func (b *brotliReader) Read(p []byte) (int, error) {
	n, err := b.reader.Read(p)
	if err != nil && err.Error() == "brotli: excessive input" {
		err = io.EOF
	}

	return n, err
}

func (d *sniffedDeflate) Read(p []byte) (int, error) {
	if d.reader == nil {
		reader, err := zlib.NewReader(&d.input)
		if err != nil {
			return d.replay(p)
		}
		d.reader = reader
	}
	n, err := d.reader.Read(p)
	if d.input.sniffing {
		if n > 0 || err == io.EOF {
			d.input.stop()
		} else if err != nil {
			return d.replay(p)
		}
	}

	return n, err
}

func (d *sniffedDeflate) replay(p []byte) (int, error) {
	d.reader = flate.NewReader(io.MultiReader(bytes.NewReader(d.input.taken), d.input.source))
	d.input.stop()

	return d.reader.Read(p)
}

func (i *deflateInput) Read(p []byte) (int, error) {
	n, err := i.source.Read(p)
	i.keep(p[:n])

	return n, err
}

func (i *deflateInput) ReadByte() (byte, error) {
	b, err := i.source.ReadByte()
	if err == nil {
		i.keep([]byte{b})
	}

	return b, err
}

func (i *deflateInput) keep(b []byte) {
	if !i.sniffing {
		return
	}
	i.taken = append(i.taken, b...)
	if len(i.taken) >= maxZlibHeaderSniffBytes {
		i.stop()
	}
}

func (i *deflateInput) stop() {
	i.sniffing = false
	i.taken = nil
}
