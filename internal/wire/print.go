package wire

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Print is a client hello with every per-connection value replaced by a marker,
// so two hellos from one client build compare equal and another client's do not.
// VersionInformation and ECHPayloadLength are kept apart because the client
// draws them per connection: compare their sets over many hellos, not one.
type Print struct {
	RecordVersion       string            `json:"recordVersion"`
	HelloVersion        string            `json:"helloVersion"`
	SessionIDLen        int               `json:"sessionIdLen"`
	CompressionMethods  string            `json:"compressionMethods"`
	GREASEExtensions    int               `json:"greaseExtensions"`
	CipherSuites        []string          `json:"cipherSuites"`
	Extensions          []string          `json:"extensions"`
	Edges               []string          `json:"edges"`
	Bodies              map[string]string `json:"bodies"`
	SignatureAlgorithms []string          `json:"signatureAlgorithms"`
	SupportedGroups     []string          `json:"supportedGroups"`
	SupportedVersions   []string          `json:"supportedVersions"`
	KeyShares           []string          `json:"keyShares"`
	ALPN                []string          `json:"alpn"`
	TransportParameters map[string]string `json:"transportParameters,omitempty"`
	VersionInformation  string            `json:"-"`
	ECHPayloadLength    int               `json:"-"`
}

// fixedTransportParameters keep one value per client build; any other
// parameter, such as initial_round_trip_time, prints as present.
var fixedTransportParameters = map[uint64]bool{
	0x01: true, 0x03: true, 0x04: true, 0x05: true, 0x06: true, 0x07: true, 0x08: true, 0x09: true,
	0x0a: true, 0x0b: true, 0x0c: true, 0x0e: true, 0x0f: true, 0x20: true, 0x3128: true,
}

const (
	extPadding        = 0x0015
	extSessionTicket  = 0x0023
	extPreSharedKey   = 0x0029
	extEarlyData      = 0x002a
	extEncryptedHello = 0xfe0d
	quicVersionInfo   = 0x11
)

// Bodies with per-connection values, or printed by their own rule.
var printedApart = map[uint16]bool{
	extServerName: true, extSupportedGroups: true, extSignatureAlgorithms: true, extPadding: true,
	extPreSharedKey: true, extEarlyData: true, extSupportedVersions: true, extKeyShare: true,
	extQUICTransportParams: true, extEncryptedHello: true,
}

func (h *Hello) Print() Print {
	out := Print{
		RecordVersion:       fmt.Sprintf("%04x", h.RecordVersion),
		HelloVersion:        fmt.Sprintf("%04x", h.HelloVersion),
		SessionIDLen:        h.SessionIDLen,
		CompressionMethods:  hex.EncodeToString(h.CompressionMethods),
		CipherSuites:        markGREASE(h.CipherSuites),
		Extensions:          hexList(sortedCopy(WithoutGREASE(h.ExtensionTypes()))),
		Bodies:              map[string]string{},
		SignatureAlgorithms: markGREASE(h.SignatureAlgorithms),
		SupportedGroups:     markGREASE(h.SupportedGroups),
		SupportedVersions:   markGREASE(h.SupportedVersions),
		ALPN:                h.ALPN,
	}
	if count := len(h.Extensions); count > 0 {
		out.Edges = []string{h.edge(h.Extensions[0]), h.edge(h.Extensions[count-1])}
	}
	for _, extension := range h.Extensions {
		if IsGREASE(extension.Type) {
			out.GREASEExtensions++
		}
	}
	if body := h.ExtensionBody(extEncryptedHello); body != nil {
		out.Bodies[fmt.Sprintf("%04x", extEncryptedHello)], out.ECHPayloadLength = echShape(body)
	}
	if h.ExtensionBody(extPreSharedKey) != nil {
		out.Bodies[fmt.Sprintf("%04x", extPreSharedKey)] = fmt.Sprintf("identities=%d binders=%d", len(h.PSKTicketAges), len(h.PSKBinderLengths))
	}
	for _, extensionType := range WithoutGREASE(h.ExtensionTypes()) {
		if printedApart[extensionType] {
			continue
		}
		body := h.ExtensionBody(extensionType)
		rendered := hex.EncodeToString(body)
		switch {
		case extensionType == extSessionTicket && len(body) > 0:
			rendered = fmt.Sprintf("ticket/%d", len(body))
		case len(body) > 16:
			sum := sha256.Sum256(body)
			rendered = fmt.Sprintf("%d:%x", len(body), sum[:6])
		}
		out.Bodies[fmt.Sprintf("%04x", extensionType)] = rendered
	}
	groupGREASE := slices.IndexFunc(h.SupportedGroups, IsGREASE)
	for index, group := range h.KeyShareGroups {
		share := fmt.Sprintf("%s/%d", markOne(group), h.KeyShareLengths[index])
		if IsGREASE(group) && groupGREASE >= 0 {
			relation := "=group"
			if group != h.SupportedGroups[groupGREASE] {
				relation = "!=group"
			}
			share = "GREASE" + relation + fmt.Sprintf("/%d", h.KeyShareLengths[index])
		}
		out.KeyShares = append(out.KeyShares, share)
	}
	if len(h.QUICTransportParams) > 0 {
		out.TransportParameters = map[string]string{}
		grease := 0
		for _, param := range h.QUICTransportParams {
			switch {
			case param.IsGREASE():
				grease++
			case param.ID == quicVersionInfo:
				out.VersionInformation = versionLayout(param.Value)
				out.TransportParameters[fmt.Sprintf("%04x", param.ID)] = "present"
			case fixedTransportParameters[param.ID]:
				out.TransportParameters[fmt.Sprintf("%04x", param.ID)] = param.Value
			default:
				out.TransportParameters[fmt.Sprintf("%04x", param.ID)] = "present"
			}
		}
		out.TransportParameters["grease"] = fmt.Sprint(grease)
	}

	return out
}

// Equal compares everything but the values Print keeps apart.
func (p Print) Equal(other Print) bool {
	return p.String() == other.String()
}

// Resumed reports a hello that offers a pre-shared key.
func (p Print) Resumed() bool {
	return slices.Contains(p.Extensions, fmt.Sprintf("%04x", extPreSharedKey))
}

func (p Print) String() string {
	var parts []string
	parts = append(parts, "record="+p.RecordVersion, "hello="+p.HelloVersion, fmt.Sprintf("sessionid=%d", p.SessionIDLen),
		"compression="+p.CompressionMethods, fmt.Sprintf("greaseextensions=%d", p.GREASEExtensions),
		"ciphers="+strings.Join(p.CipherSuites, ","), "extensions="+strings.Join(p.Extensions, ","),
		"edges="+strings.Join(p.Edges, ","), "sigalgs="+strings.Join(p.SignatureAlgorithms, ","),
		"groups="+strings.Join(p.SupportedGroups, ","), "versions="+strings.Join(p.SupportedVersions, ","),
		"keyshares="+strings.Join(p.KeyShares, ","), "alpn="+strings.Join(p.ALPN, ","))
	for _, key := range sortedKeys(p.Bodies) {
		parts = append(parts, "body "+key+"="+p.Bodies[key])
	}
	for _, key := range sortedKeys(p.TransportParameters) {
		parts = append(parts, "param "+key+"="+p.TransportParameters[key])
	}

	return strings.Join(parts, " ")
}

// edge marks the positions a client fixes: GREASE at either end and
// pre_shared_key, which must come last. A permuted extension shows as *.
func (h *Hello) edge(extension Extension) string {
	switch {
	case IsGREASE(extension.Type):
		return fmt.Sprintf("GREASE/%d", extension.Length)
	case extension.Type == extPreSharedKey:
		return fmt.Sprintf("%04x", extension.Type)
	}

	return "*"
}

// echShape renders a GREASE ECH outer extension as its fixed fields, the
// type, KDF, AEAD and enc length, and returns the payload length apart; the
// config ID, enc and payload are random.
func echShape(body []byte) (string, int) {
	reader := &byteReader{buf: body}
	kind, kindErr := reader.u8()
	kdf, kdfErr := reader.u16()
	aead, aeadErr := reader.u16()
	_, idErr := reader.u8()
	encLength, encErr := reader.u16()
	_, skipErr := reader.skip(int(encLength))
	payloadLength, payloadErr := reader.u16()
	if err := errors.Join(kindErr, kdfErr, aeadErr, idErr, encErr, skipErr, payloadErr); err != nil {
		return "invalid/" + hex.EncodeToString(body), 0
	}

	return fmt.Sprintf("type=%d kdf=%04x aead=%04x enc=%d", kind, kdf, aead, encLength), int(payloadLength)
}

// versionLayout writes chosen|other with each GREASE version as G.
func versionLayout(value string) string {
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) < 4 || len(raw)%4 != 0 {
		return "invalid:" + value
	}
	words := make([]string, 0, len(raw)/4)
	for offset := 0; offset < len(raw); offset += 4 {
		word := hex.EncodeToString(raw[offset : offset+4])
		if raw[offset]&0x0f == 0x0a && raw[offset+1]&0x0f == 0x0a && raw[offset+2]&0x0f == 0x0a && raw[offset+3]&0x0f == 0x0a {
			word = "G"
		}
		words = append(words, word)
	}

	return words[0] + "|" + strings.Join(words[1:], ",")
}

func markGREASE(values []uint16) []string {
	out := make([]string, len(values))
	for index, value := range values {
		out[index] = markOne(value)
	}

	return out
}

func markOne(value uint16) string {
	if IsGREASE(value) {
		return "GREASE"
	}

	return fmt.Sprintf("%04x", value)
}

func sortedCopy(values []uint16) []uint16 {
	sorted := slices.Clone(values)
	slices.Sort(sorted)

	return sorted
}

func sortedKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	return keys
}

// CaptureFixture holds the distinct prints of the browser role of captures of
// one build, written by wirediff -fingerprint and read by the library's capture
// tests.
type CaptureFixture struct {
	Browser      string      `json:"browser"`
	Captures     []string    `json:"captures"`
	TLS          HelloPrints `json:"tls"`
	QUIC         HelloPrints `json:"quic"`
	WebTransport HelloPrints `json:"webtransport"`
}

// HelloPrints holds one transport's prints, apart for fresh and resumed
// connections, and the sets of the values Print keeps apart.
type HelloPrints struct {
	Fresh             []Print  `json:"fresh"`
	Resumed           []Print  `json:"resumed,omitempty"`
	VersionLayouts    []string `json:"versionLayouts,omitempty"`
	ECHPayloadLengths []int    `json:"echPayloadLengths,omitempty"`
}

// Add files a hello's print under its variant and its per-connection values
// under their sets, each once.
func (h *HelloPrints) Add(print Print) {
	prints := &h.Fresh
	if print.Resumed() {
		prints = &h.Resumed
	}
	if !slices.ContainsFunc(*prints, print.Equal) {
		*prints = append(*prints, print)
	}
	if layout := print.VersionInformation; layout != "" && !slices.Contains(h.VersionLayouts, layout) {
		h.VersionLayouts = append(h.VersionLayouts, layout)
		slices.Sort(h.VersionLayouts)
	}
	if length := print.ECHPayloadLength; length > 0 && !slices.Contains(h.ECHPayloadLengths, length) {
		h.ECHPayloadLengths = append(h.ECHPayloadLengths, length)
		slices.Sort(h.ECHPayloadLengths)
	}
}
