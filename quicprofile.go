package headless

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/kulikov0/headless-client/quic"
)

const (
	quicInitialPacketSize                  = 1250
	quicConnectionIDLength                 = 0
	quicInitialMaxData                     = 15728640
	quicInitialMaxStreamData               = 6291456
	quicMaxIncomingStreams                 = 100
	quicMaxIncomingUniStreams              = 103
	quicMaxDatagramFrameSize               = 65536
	quicTransportParametersExtensionID     = 57
	quicVersionInformationParameterID      = 0x11
	quicGoogleConnectionOptionsParameterID = 0x3128
	quicChosenVersion                      = 1
)

type QUICTransport int

const (
	QUICWebTransport QUICTransport = iota
	QUICHTTP3
)

type chromeGroup struct {
	id       utls.CurveID
	keyShare bool
}

type QUICOptions struct {
	Transport          QUICTransport
	ServerName         string
	ALPN               []string
	InsecureSkipVerify bool
	// Deprecated: datagrams are always on, as in Chrome.
	EnableDatagrams bool
	KeepAlivePeriod time.Duration
	MaxIdleTimeout  time.Duration
	KeyLogWriter    io.Writer
}

var (
	boringSSLDefaultSignatureAlgorithms = []utls.SignatureScheme{
		0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
	}
	boringSSLDefaultSupportedGroups = []utls.CurveID{utls.X25519MLKEM768, utls.X25519, utls.CurveP256, utls.CurveP384}
	boringSSLPostQuantumGroups      = []utls.CurveID{utls.X25519MLKEM768, utls.CurveID(0x0202)}
	chromeSupportedGroups           = []chromeGroup{
		{id: utls.X25519MLKEM768, keyShare: true},
		{id: utls.X25519, keyShare: true},
		{id: utls.CurveP256},
		{id: utls.CurveP384},
	}
	chromeGoogleConnectionOptions = []byte("ORIG")
)

func boringSSLDefaultKeyShares(groups []utls.CurveID) []utls.CurveID {
	shares := []utls.CurveID{groups[0]}
	postQuantum := slices.Contains(boringSSLPostQuantumGroups, groups[0])
	for _, group := range groups[1:] {
		if slices.Contains(boringSSLPostQuantumGroups, group) != postQuantum {
			return append(shares, group)
		}
	}

	return shares
}

func chromeQUICGroups(transport QUICTransport) (groups, shares []utls.CurveID) {
	if transport != QUICHTTP3 {
		groups = slices.Clone(boringSSLDefaultSupportedGroups)
		return groups, boringSSLDefaultKeyShares(groups)
	}
	for _, group := range chromeSupportedGroups {
		groups = append(groups, group.id)
		if group.keyShare {
			shares = append(shares, group.id)
		}
	}

	return groups, shares
}

func (p Profile) quicClientHelloSpec(transport QUICTransport, alpn []string) *utls.ClientHelloSpec {
	groups, shareGroups := chromeQUICGroups(transport)
	shares := make([]utls.KeyShare, 0, len(shareGroups))
	for _, group := range shareGroups {
		shares = append(shares, utls.KeyShare{Group: group})
	}
	extensions := []utls.TLSExtension{
		&utls.UtlsCompressCertExtension{Algorithms: []utls.CertCompressionAlgo{utls.CertCompressionBrotli}},
		&utls.SNIExtension{},
		&utls.SupportedVersionsExtension{Versions: []uint16{utls.VersionTLS13}},
		&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
		&utls.GenericExtension{Id: quicTransportParametersExtensionID},
		&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: boringSSLDefaultSignatureAlgorithms},
		&utls.ApplicationSettingsExtensionNew{SupportedProtocols: alpn},
		&utls.KeyShareExtension{KeyShares: shares},
		&utls.SupportedCurvesExtension{Curves: groups},
		&utls.ALPNExtension{AlpnProtocols: alpn},
	}
	if transport == QUICHTTP3 {
		extensions = append(extensions, utls.BoringGREASEECH(), chromeTrustAnchorsExtension())
	}

	return &utls.ClientHelloSpec{
		TLSVersMin:         utls.VersionTLS13,
		TLSVersMax:         utls.VersionTLS13,
		CipherSuites:       []uint16{utls.TLS_AES_128_GCM_SHA256, utls.TLS_AES_256_GCM_SHA384, utls.TLS_CHACHA20_POLY1305_SHA256},
		CompressionMethods: []uint8{0},
		Extensions:         permuteChromeExtensions(extensions),
	}
}

func chromeGreasedQUICVersion() uint32 {
	var raw [4]byte
	rand.Read(raw[:])

	return binary.BigEndian.Uint32(raw[:])&0xf0f0f0f0 | 0x0a0a0a0a
}

func chromeQUICVersionInformation() []byte {
	others := []uint32{quicChosenVersion}
	others = slices.Insert(others, randomIndex(len(others)+1), chromeGreasedQUICVersion())
	out := binary.BigEndian.AppendUint32(make([]byte, 0, 4+4*len(others)), quicChosenVersion)
	for _, version := range others {
		out = binary.BigEndian.AppendUint32(out, version)
	}

	return out
}

func chromeQUICTransportParameters(transport QUICTransport) map[uint64][]byte {
	parameters := map[uint64][]byte{
		quicVersionInformationParameterID: chromeQUICVersionInformation(),
	}
	if transport == QUICHTTP3 {
		parameters[quicGoogleConnectionOptionsParameterID] = chromeGoogleConnectionOptions
	}

	return parameters
}

func (o QUICOptions) alpn() []string {
	if len(o.ALPN) > 0 {
		return o.ALPN
	}

	return []string{"h3"}
}

func (p Profile) QUICConfig(options QUICOptions) (*utls.Config, *quic.Config) {
	alpn := options.alpn()
	tlsConfig := chromeTLSConfig(options.ServerName, options.InsecureSkipVerify, options.KeyLogWriter)
	tlsConfig.NextProtos = alpn
	quicConfig := &quic.Config{
		EnableDatagrams:                true,
		KeepAlivePeriod:                options.KeepAlivePeriod,
		MaxIdleTimeout:                 options.MaxIdleTimeout,
		TransportParameterOrder:        quic.TransportParameterOrderChrome,
		CachedClientHelloSpec:          p.quicClientHelloSpec(options.Transport, alpn),
		ConnectionIDLength:             quicConnectionIDLength,
		InitialPacketSize:              quicInitialPacketSize,
		MaxIncomingStreams:             quicMaxIncomingStreams,
		MaxIncomingUniStreams:          quicMaxIncomingUniStreams,
		InitialStreamReceiveWindow:     quicInitialMaxStreamData,
		InitialConnectionReceiveWindow: quicInitialMaxData,
		MaxDatagramFrameSize:           quicMaxDatagramFrameSize,
		AdditionalTransportParameters:  chromeQUICTransportParameters(options.Transport),
		DisableClientHelloScrambling:   true,
	}

	return tlsConfig, quicConfig
}

func (p Profile) DialQUIC(ctx context.Context, address string, options QUICOptions) (*quic.Conn, error) {
	if options.ServerName == "" {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			host = address
		}
		options.ServerName = host
	}
	tlsConfig, quicConfig := p.QUICConfig(options)

	return quic.DialAddrEarly(ctx, address, tlsConfig, quicConfig)
}
