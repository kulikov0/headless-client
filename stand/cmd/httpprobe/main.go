package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	headless "github.com/kulikov0/headless-client"
)

func main() {
	count := flag.Int("n", 3, "fresh TCP connections, one document request each")
	quicCount := flag.Int("quic", 2, "HTTP/3 QUIC handshakes to the same host")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: httpprobe [-n N] [-quic N] URL")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	target, err := url.Parse(flag.Arg(0))
	if err != nil {
		fail("%v", err)
	}

	for attempt := 0; attempt < *count; attempt++ {
		if err := fetchDocument(target); err != nil {
			fmt.Printf("tcp %d: %v\n", attempt, err)
		}
	}
	for attempt := 0; attempt < *quicCount; attempt++ {
		if err := handshakeQUIC(target); err != nil {
			fmt.Printf("quic %d: %v\n", attempt, err)
		}
	}
}

func fetchDocument(target *url.URL) error {
	client := &http.Client{Transport: headless.ChromeWindows.Transport(headless.TLSOptions{}), Timeout: 20 * time.Second}
	request, err := http.NewRequest(http.MethodGet, target.String(), nil)
	if err != nil {
		return err
	}
	request.Header = headless.ChromeWindows.Headers(headless.DestDocument)
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	body, _ := io.Copy(io.Discard, response.Body)
	fmt.Printf("tcp %s %s %d bytes\n", response.Proto, response.Status, body)

	return nil
}

func handshakeQUIC(target *url.URL) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	port := target.Port()
	if port == "" {
		port = "443"
	}
	conn, err := headless.ChromeWindows.DialQUIC(ctx, net.JoinHostPort(target.Hostname(), port), headless.QUICOptions{
		Transport:    headless.QUICHTTP3,
		KeyLogWriter: headless.KeyLogWriter(),
	})
	if err != nil {
		return err
	}
	state := conn.ConnectionState()
	fmt.Printf("quic %s alpn %s\n", conn.RemoteAddr(), state.TLS.NegotiatedProtocol)

	return conn.CloseWithError(0, "")
}

func fail(format string, arguments ...any) {
	fmt.Fprintf(os.Stderr, "httpprobe: "+format+"\n", arguments...)
	os.Exit(1)
}
