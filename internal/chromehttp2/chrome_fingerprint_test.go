package http2

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

type capturedHandshake struct {
	settings            []Setting
	connWindowIncrement uint32
}

func readClientHandshake(serverConn net.Conn) (capturedHandshake, error) {
	var captured capturedHandshake
	preface := make([]byte, len(clientPreface))
	if _, err := io.ReadFull(serverConn, preface); err != nil {
		return captured, fmt.Errorf("read preface: %w", err)
	}
	framer := NewFramer(serverConn, serverConn)
	settingsFrame, err := framer.ReadFrame()
	if err != nil {
		return captured, fmt.Errorf("read settings frame: %w", err)
	}
	settings, ok := settingsFrame.(*SettingsFrame)
	if !ok {
		return captured, fmt.Errorf("first frame is %T, want *SettingsFrame", settingsFrame)
	}
	settings.ForeachSetting(func(setting Setting) error {
		captured.settings = append(captured.settings, setting)
		return nil
	})
	windowFrame, err := framer.ReadFrame()
	if err != nil {
		return captured, fmt.Errorf("read window update frame: %w", err)
	}
	windowUpdate, ok := windowFrame.(*WindowUpdateFrame)
	if !ok {
		return captured, fmt.Errorf("second frame is %T, want *WindowUpdateFrame", windowFrame)
	}
	captured.connWindowIncrement = windowUpdate.Increment
	return captured, nil
}

func TestChromeH2SettingsFingerprint(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	resultChan := make(chan capturedHandshake, 1)
	errorChan := make(chan error, 1)
	go func() {
		captured, err := readClientHandshake(serverConn)
		if err != nil {
			errorChan <- err
			return
		}
		resultChan <- captured
	}()

	transport := &Transport{}
	if _, err := transport.NewClientConn(clientConn); err != nil {
		t.Fatalf("NewClientConn: %v", err)
	}

	select {
	case err := <-errorChan:
		t.Fatalf("server read: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for client handshake")
	case captured := <-resultChan:
		wantSettings := []Setting{
			{ID: SettingHeaderTableSize, Val: 65536},
			{ID: SettingEnablePush, Val: 0},
			{ID: SettingInitialWindowSize, Val: 6291456},
			{ID: SettingMaxHeaderListSize, Val: 262144},
		}
		if fmt.Sprint(captured.settings) != fmt.Sprint(wantSettings) {
			t.Fatalf("SETTINGS = %v, want %v", captured.settings, wantSettings)
		}
		if captured.connWindowIncrement != 15663105 {
			t.Fatalf("connection WINDOW_UPDATE increment = %d, want 15663105", captured.connWindowIncrement)
		}
	}
}

// serveResponse answers the client's first request with a 200 whose header
// block starts with a dynamic table size update when tableSize is set.
func serveResponse(serverConn net.Conn, tableSize uint32, fields []hpack.HeaderField) {
	preface := make([]byte, len(clientPreface))
	if _, err := io.ReadFull(serverConn, preface); err != nil {
		return
	}
	framer := NewFramer(serverConn, serverConn)
	requests := make(chan uint32, 1)
	go func() {
		for {
			frame, err := framer.ReadFrame()
			if err != nil {
				return
			}
			if headers, ok := frame.(*HeadersFrame); ok {
				requests <- headers.StreamID
			}
		}
	}()
	if err := framer.WriteSettings(); err != nil {
		return
	}
	var streamID uint32
	select {
	case streamID = <-requests:
	case <-time.After(5 * time.Second):
		return
	}

	var block bytes.Buffer
	encoder := hpack.NewEncoder(&block)
	if tableSize != 0 {
		encoder.SetMaxDynamicTableSizeLimit(tableSize)
		encoder.SetMaxDynamicTableSize(tableSize)
	}
	encoder.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
	for _, field := range fields {
		encoder.WriteField(field)
	}
	fragment := block.Bytes()
	for first := true; first || len(fragment) > 0; first = false {
		chunk := fragment[:min(len(fragment), 16384)]
		fragment = fragment[len(chunk):]
		var err error
		if first {
			err = framer.WriteHeaders(HeadersFrameParam{StreamID: streamID, BlockFragment: chunk, EndHeaders: len(fragment) == 0})
		} else {
			err = framer.WriteContinuation(streamID, len(fragment) == 0, chunk)
		}
		if err != nil {
			return
		}
	}
	framer.WriteData(streamID, true, []byte("ok"))
}

func roundTripResponse(t *testing.T, tableSize uint32, fields []hpack.HeaderField) (*http.Response, error) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() {
		clientConn.Close()
		serverConn.Close()
	})
	deadline := time.Now().Add(5 * time.Second)
	clientConn.SetDeadline(deadline)
	serverConn.SetDeadline(deadline)
	go serveResponse(serverConn, tableSize, fields)

	transport := &Transport{}
	conn, err := transport.NewClientConn(clientConn)
	if err != nil {
		t.Fatalf("NewClientConn: %v", err)
	}
	request, err := http.NewRequest("GET", "https://example.com/", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	return conn.RoundTrip(request)
}

// headerListOf returns fields that bring a response header list, counted as
// name+value+32 per field with :status, to size, ending in a field named last.
func headerListOf(size uint32, last string) []hpack.HeaderField {
	used := hpack.HeaderField{Name: ":status", Value: "200"}.Size()
	lastOverhead := uint32(len(last)) + 32
	var fields []hpack.HeaderField
	for {
		pad := hpack.HeaderField{Name: fmt.Sprintf("x-pad-%02d", len(fields)), Value: strings.Repeat("a", 16000)}
		if used+pad.Size()+lastOverhead >= size {
			break
		}
		fields = append(fields, pad)
		used += pad.Size()
	}
	return append(fields, hpack.HeaderField{Name: last, Value: strings.Repeat("t", int(size-used-lastOverhead))})
}

func TestChromeH2ResponseHeaderLimits(t *testing.T) {
	declared := make([]string, 9000)
	for i := range declared {
		declared[i] = fmt.Sprintf("t%d", i)
	}
	tests := []struct {
		name         string
		tableSize    uint32
		fields       []hpack.HeaderField
		wantReset    bool
		wantTrailers int
	}{
		{name: "dynamic table size update to the advertised 65536", tableSize: 65536},
		{name: "header list at the advertised limit", fields: headerListOf(262144, "x-last")},
		{name: "header list over the advertised limit", fields: headerListOf(262145, "x-last"), wantReset: true},
		{name: "trailer field over the advertised limit", fields: headerListOf(262145, "trailer"), wantReset: true},
		{name: "trailer field of 8200 empty names", fields: []hpack.HeaderField{{Name: "trailer", Value: strings.Repeat(",", 8200)}}},
		{name: "trailer field declaring 9000 names", fields: []hpack.HeaderField{{Name: "trailer", Value: strings.Join(declared, ",")}}, wantTrailers: 8192},
		{name: "trailer field repeating one name 8192 times", fields: []hpack.HeaderField{{Name: "trailer", Value: strings.Repeat("dup,", 8192) + "last"}}, wantTrailers: 2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response, err := roundTripResponse(t, test.tableSize, test.fields)
			if test.wantReset {
				var streamErr StreamError
				if !errors.As(err, &streamErr) || streamErr.Code != ErrCodeProtocol {
					t.Fatalf("error = %v, want a PROTOCOL_ERROR stream reset, chrome counts every field against one 262144 list", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("round trip: %v", err)
			}
			defer response.Body.Close()
			if _, err := io.ReadAll(response.Body); err != nil {
				t.Fatalf("read body: %v", err)
			}
			if len(response.Trailer) != test.wantTrailers {
				t.Fatalf("declared trailers = %d, want %d", len(response.Trailer), test.wantTrailers)
			}
		})
	}
}
