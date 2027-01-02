package http3

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"io"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/kulikov0/headless-client/quic"
	"github.com/kulikov0/headless-client/quic/quicvarint"
	tls "github.com/refraction-networking/utls"
)

func parseSettingsAndTrailingFrames(t *testing.T, b []byte) (settings [][2]uint64, trailingFrames [][2]uint64) {
	t.Helper()
	streamType, n, err := quicvarint.Parse(b)
	if err != nil {
		t.Fatalf("cannot parse the stream type: %v", err)
	}
	if streamType != streamTypeControlStream {
		t.Fatalf("stream type is 0x%x, want the control stream 0x%x", streamType, streamTypeControlStream)
	}
	b = b[n:]

	for len(b) > 0 {
		frameType, typeLen, err := quicvarint.Parse(b)
		if err != nil {
			t.Fatalf("cannot parse a frame type: %v", err)
		}
		b = b[typeLen:]
		payloadLen, lengthLen, err := quicvarint.Parse(b)
		if err != nil {
			t.Fatalf("cannot parse a frame length: %v", err)
		}
		b = b[lengthLen:]
		if uint64(len(b)) < payloadLen {
			t.Fatalf("frame 0x%x claims %d payload bytes, %d left", frameType, payloadLen, len(b))
		}
		payload := b[:payloadLen]
		b = b[payloadLen:]
		if frameType != 0x4 {
			trailingFrames = append(trailingFrames, [2]uint64{frameType, payloadLen})
			continue
		}
		for len(payload) > 0 {
			id, idLen, err := quicvarint.Parse(payload)
			if err != nil {
				t.Fatalf("cannot parse a setting identifier: %v", err)
			}
			payload = payload[idLen:]
			value, valueLen, err := quicvarint.Parse(payload)
			if err != nil {
				t.Fatalf("cannot parse a setting value: %v", err)
			}
			payload = payload[valueLen:]
			settings = append(settings, [2]uint64{id, value})
		}
	}

	return settings, trailingFrames
}

func newTestSettingsFrame() *settingsFrame {
	return &settingsFrame{
		QPACKMaxTableCapacity: -1,
		MaxFieldSectionSize:   -1,
		QPACKBlockedStreams:   -1,
		Other:                 map[uint64]uint64{0x2b603742: 1},
	}
}

func TestControlStreamSortsTheSettingsByIdentifier(t *testing.T) {
	// 0x02 sorts before MAX_FIELD_SECTION_SIZE, so a serializer that writes the
	// known identifiers first and then ranges over Other cannot pass this.
	frame := &settingsFrame{
		QPACKMaxTableCapacity: 65536,
		MaxFieldSectionSize:   16384,
		QPACKBlockedStreams:   100,
		Datagram:              true,
		Other:                 map[uint64]uint64{0xffd277: 1, 0x2b603742: 1, 0x02: 7},
	}
	settings, _ := parseSettingsAndTrailingFrames(t, appendControlStream(nil, frame, false))

	want := [][2]uint64{
		{0x01, 65536},
		{0x02, 7},
		{0x06, 16384},
		{0x07, 100},
		{0x33, 1},
		{0xffd277, 1},
		{0x2b603742, 1},
	}
	if len(settings) != len(want) {
		t.Fatalf("serialized %d settings, want %d: %v", len(settings), len(want), settings)
	}
	for i, entry := range want {
		if settings[i] != entry {
			t.Fatalf("setting %d is {0x%x, %d}, want {0x%x, %d}; the frame is not in ascending identifier order: %v",
				i, settings[i][0], settings[i][1], entry[0], entry[1], settings)
		}
	}
}

func TestControlStreamGreasesTheSettingsAndAppendsAGreasingFrame(t *testing.T) {
	const runs = 200
	distinctIDs := map[uint64]int{}
	distinctFrameTypes := map[uint64]int{}
	var sawNonEmptyGreasePayload bool

	for range runs {
		frame := newTestSettingsFrame()
		settings, trailingFrames := parseSettingsAndTrailingFrames(t, appendControlStream(nil, frame, true))

		if len(settings) != 2 {
			t.Fatalf("serialized %d settings, want the webtransport one plus a greased one: %v", len(settings), settings)
		}
		var greasedID uint64
		for _, entry := range settings {
			if entry[0] != 0x2b603742 {
				greasedID = entry[0]
			}
		}
		if greasedID == 0 {
			t.Fatalf("no greased identifier in %v", settings)
		}
		if (greasedID-0x21)%0x1f != 0 {
			t.Fatalf("greased identifier 0x%x is not 0x1f*N+0x21", greasedID)
		}
		distinctIDs[greasedID]++

		if len(trailingFrames) != 1 {
			t.Fatalf("SETTINGS is followed by %d frames, want exactly one greasing frame: %v", len(trailingFrames), trailingFrames)
		}
		frameType, payloadLen := trailingFrames[0][0], trailingFrames[0][1]
		if (frameType-0x21)%0x1f != 0 {
			t.Fatalf("greasing frame type 0x%x is not 0x1f*N+0x21", frameType)
		}
		if payloadLen > 3 {
			t.Fatalf("greasing frame carries %d payload bytes, quiche draws rand32 %% 4", payloadLen)
		}
		if payloadLen > 0 {
			sawNonEmptyGreasePayload = true
		}
		distinctFrameTypes[frameType]++
	}

	if len(distinctIDs) < runs/2 {
		t.Fatalf("only %d distinct greased identifiers over %d runs, the draw is not random", len(distinctIDs), runs)
	}
	if len(distinctFrameTypes) < runs/2 {
		t.Fatalf("only %d distinct greasing frame types over %d runs, the draw is not random", len(distinctFrameTypes), runs)
	}
	if !sawNonEmptyGreasePayload {
		t.Fatal("every greasing frame had an empty payload, the length is not drawn from rand32 % 4")
	}
}

func TestControlStreamStaysCleanWithoutGreasing(t *testing.T) {
	frame := newTestSettingsFrame()
	settings, trailingFrames := parseSettingsAndTrailingFrames(t, appendControlStream(nil, frame, false))

	if len(settings) != 1 || settings[0] != [2]uint64{0x2b603742, 1} {
		t.Fatalf("serialized %v, want only the webtransport setting", settings)
	}
	if len(trailingFrames) != 0 {
		t.Fatalf("SETTINGS is followed by %v, want nothing", trailingFrames)
	}
}

func loopbackConns(t *testing.T, ctx context.Context) (client, server *quic.Conn) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{NextProtoH3},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	client, err = quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{NextProtoH3}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.CloseWithError(0, "") })
	server, err = listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}

	return client, server
}

func TestExtendedConnectSendsNoPriorityUpdate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, server := loopbackConns(t, ctx)
	serverControl, err := server.OpenUniStream()
	if err != nil {
		t.Fatal(err)
	}
	settings := &settingsFrame{QPACKMaxTableCapacity: -1, MaxFieldSectionSize: -1, QPACKBlockedStreams: -1, ExtendedConnect: true}
	if _, err := serverControl.Write(appendControlStream(nil, settings, false)); err != nil {
		t.Fatal(err)
	}

	conn := (&Transport{SendGreaseFrames: true}).NewClientConn(client)
	go conn.RoundTrip(chromeWebTransportConnectRequest(t).WithContext(ctx))
	if _, err := server.AcceptStream(ctx); err != nil {
		t.Fatalf("the extended CONNECT never reached the server: %v", err)
	}
	get, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://localhost/", nil)
	if err != nil {
		t.Fatal(err)
	}
	go conn.RoundTrip(get)
	getStream, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("the GET never reached the server: %v", err)
	}

	control := acceptClientControlStream(t, ctx, server)
	control.SetReadDeadline(time.Now().Add(5 * time.Second))
	reader := quicvarint.NewReader(control)
	for {
		frameType, err := quicvarint.Read(reader)
		if err != nil {
			t.Fatalf("no PRIORITY_UPDATE on the control stream: %v", err)
		}
		length, err := quicvarint.Read(reader)
		if err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(reader, payload); err != nil {
			t.Fatal(err)
		}
		if frameType != priorityUpdateFrameType {
			continue
		}
		streamID, _, err := quicvarint.Parse(payload)
		if err != nil {
			t.Fatal(err)
		}
		if streamID != uint64(getStream.StreamID()) {
			t.Fatalf("the first PRIORITY_UPDATE names stream %d, the GET is %d; chrome sends none for an extended CONNECT", streamID, getStream.StreamID())
		}

		return
	}
}

func acceptClientControlStream(t *testing.T, ctx context.Context, server *quic.Conn) *quic.ReceiveStream {
	t.Helper()
	for {
		stream, err := server.AcceptUniStream(ctx)
		if err != nil {
			t.Fatalf("the client opened no control stream: %v", err)
		}
		streamType, err := quicvarint.Read(quicvarint.NewReader(stream))
		if err != nil {
			t.Fatal(err)
		}
		if streamType == streamTypeControlStream {
			return stream
		}
	}
}
