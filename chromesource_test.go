package headless

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	utls "github.com/refraction-networking/utls"

	"github.com/kulikov0/headless-client/internal/chromesource"
)

func measuredSource(t *testing.T) *chromesource.Snapshot {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join("testdata", "chromesource", measuredChromeVersion+".*.json"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("want one source snapshot for chrome %s, found %v; run: go run ./internal/cmd/chromesource snapshot <version>", measuredChromeVersion, matches)
	}
	snapshot, err := chromesource.Load(matches[0])
	if err != nil {
		t.Fatal(err)
	}

	return snapshot
}

var leadingCodepoint = regexp.MustCompile(`0x[0-9a-f]{4}`)

func sourceCodepoints(t *testing.T, values []string) []uint16 {
	t.Helper()
	out := make([]uint16, 0, len(values))
	for _, value := range values {
		parsed, err := strconv.ParseUint(leadingCodepoint.FindString(value), 0, 16)
		if err != nil {
			t.Fatalf("no codepoint in %q", value)
		}
		out = append(out, uint16(parsed))
	}

	return out
}

func withoutGREASE[Value ~uint16](values []Value) []uint16 {
	out := make([]uint16, 0, len(values))
	for _, value := range values {
		if !isGREASE(uint16(value)) {
			out = append(out, uint16(value))
		}
	}

	return out
}

func tcpHelloSpec(t *testing.T) *utls.ClientHelloSpec {
	t.Helper()
	spec, err := ChromeWindows.clientHelloSpec(nil, false)
	if err != nil {
		t.Fatal(err)
	}

	return spec
}

func sourceSendsGREASE(source *chromesource.Snapshot) bool {
	return slices.Contains(source.Value("tls.ssl_calls"), "SSL_CTX_set_grease_enabled")
}

func sourceSendsTrustAnchors(source *chromesource.Snapshot) bool {
	return source.Feature("features.net", "kTLSTrustAnchorIDs") == "ENABLED" &&
		source.Feature("features.net", "kNonMtcTrustAnchorIDs") == "ENABLED" &&
		slices.Contains(source.Value("tls.ssl_calls"), "SSL_set1_requested_trust_anchors") &&
		len(source.Value("tls.trust_anchor_ids")) > 0
}

func trustAnchorsBody(t *testing.T, source *chromesource.Snapshot) []byte {
	t.Helper()
	var list []byte
	for _, dotted := range source.Value("tls.trust_anchor_ids") {
		encoded, err := chromesource.EncodeRelativeOID(dotted)
		if err != nil {
			t.Fatal(err)
		}
		list = append(append(list, byte(len(encoded))), encoded...)
	}

	return append(binary.BigEndian.AppendUint16(nil, uint16(len(list))), list...)
}

func specExtension(spec *utls.ClientHelloSpec, id uint16) *utls.GenericExtension {
	for _, extension := range spec.Extensions {
		if generic, ok := extension.(*utls.GenericExtension); ok && generic.Id == id {
			return generic
		}
	}

	return nil
}

func TestDocumentAcceptMatchesTheChromiumSource(t *testing.T) {
	source := measuredSource(t)
	if !slices.Contains(source.Value("gn.enable_dav1d_decoder"), "enable_dav1d_decoder = use_blink") {
		t.Fatalf("media_options.gni no longer ties dav1d to blink: %q; the first branch of content_constants_internal.h may not be the desktop one", source.Value("gn.enable_dav1d_decoder"))
	}
	want := source.Value("accept.document")[0]
	if source.Feature("features.blink", "kJXLImageFormat") == "ENABLED" && slices.Equal(source.Value("gn.enable_jxl_decoder"), []string{"true"}) {
		want = source.Value("accept.document_jxl")[0]
	}
	want += source.Value("accept.sxg_suffix")[0]

	got := ChromeWindows.Headers(DestDocument).Get("Accept")
	if got != want {
		t.Fatalf("document Accept is %q, chrome %s builds %q", got, source.Version, want)
	}
}

func TestBrandGreaseTablesMatchTheChromiumSource(t *testing.T) {
	source := measuredSource(t)
	if !slices.Equal(greasedBrandSeparators, source.Value("ua.greasey_chars")) {
		t.Fatalf("separators %q, chrome %s has %q", greasedBrandSeparators, source.Version, source.Value("ua.greasey_chars"))
	}
	if !slices.Equal(greasedBrandVersions, source.Value("ua.greased_versions")) {
		t.Fatalf("versions %q, chrome %s has %q", greasedBrandVersions, source.Version, source.Value("ua.greased_versions"))
	}
}

func TestTLSSignatureAlgorithmsMatchTheChromiumSource(t *testing.T) {
	source := measuredSource(t)
	want := sourceCodepoints(t, source.Value("tls.verify_prefs"))
	if source.Value("tls.verify_prefs_mldsa") != nil && source.Feature("features.net", "kTlsMldsaSignatures") == "ENABLED" {
		want = sourceCodepoints(t, source.Value("tls.verify_prefs_mldsa"))
	}
	greaseFlag := source.Value("boringssl.sigalgs_grease_flag")
	greased := slices.Equal(greaseFlag, []string{"grease_enabled"}) && sourceSendsGREASE(source) ||
		slices.Equal(greaseFlag, []string{"grease_sigalgs_enabled"}) && slices.Contains(source.Value("tls.ssl_calls"), "SSL_CTX_set_grease_sigalgs_enabled")

	for _, alpnOverride := range [][]string{nil, {"http/1.1"}} {
		var got []uint16
		for _, scheme := range specSignatureAlgorithms(t, ChromeWindows, alpnOverride) {
			got = append(got, uint16(scheme))
		}
		if greased {
			if len(got) == 0 || !isGREASE(got[0]) {
				t.Fatalf("signature algorithms %#04x, chrome %s leads them with GREASE", got, source.Version)
			}
			got = got[1:]
		}
		if !slices.Equal(got, want) {
			t.Fatalf("signature algorithms %#04x, kVerifyPrefs of chrome %s is %#04x", got, source.Version, want)
		}
	}
}

func TestTLSGroupsAndKeySharesMatchTheChromiumSource(t *testing.T) {
	source := measuredSource(t)
	var groups, shares []uint16
	for _, entry := range source.Value("tls.groups") {
		codepoint := sourceCodepoints(t, []string{entry})[0]
		groups = append(groups, codepoint)
		if strings.Contains(entry, "send_key_share=true") {
			shares = append(shares, codepoint)
		}
	}

	for _, extension := range tcpHelloSpec(t).Extensions {
		switch typed := extension.(type) {
		case *utls.SupportedCurvesExtension:
			if got := withoutGREASE(typed.Curves); !slices.Equal(got, groups) {
				t.Fatalf("supported groups %#04x, kDefaultSSLSupportedGroups of chrome %s is %#04x", got, source.Version, groups)
			}
			if sourceSendsGREASE(source) && !isGREASE(uint16(typed.Curves[0])) {
				t.Fatalf("supported groups %#04x lack the leading GREASE", typed.Curves)
			}
		case *utls.KeyShareExtension:
			var got []uint16
			for _, share := range typed.KeyShares {
				got = append(got, uint16(share.Group))
			}
			if got := withoutGREASE(got); !slices.Equal(got, shares) {
				t.Fatalf("key shares %#04x, chrome %s sends shares for %#04x", got, source.Version, shares)
			}
		}
	}
}

func TestTLSTrustAnchorsMatchTheChromiumSource(t *testing.T) {
	source := measuredSource(t)
	extension := specExtension(tcpHelloSpec(t), trustAnchorsExtensionID)
	if !sourceSendsTrustAnchors(source) {
		if extension != nil {
			t.Fatalf("the hello carries trust_anchors, chrome %s does not advertise them", source.Version)
		}
		return
	}
	if extension == nil {
		t.Fatalf("the hello carries no trust_anchors, chrome %s advertises %d ids", source.Version, len(source.Value("tls.trust_anchor_ids")))
	}
	if want := trustAnchorsBody(t, source); !bytes.Equal(extension.Data, want) {
		t.Fatalf("trust_anchors body %x, chrome %s sends %x", extension.Data, source.Version, want)
	}
}

func specGroups(spec *utls.ClientHelloSpec) (groups, shares []uint16) {
	for _, extension := range spec.Extensions {
		switch typed := extension.(type) {
		case *utls.SupportedCurvesExtension:
			for _, group := range typed.Curves {
				groups = append(groups, uint16(group))
			}
		case *utls.KeyShareExtension:
			for _, share := range typed.KeyShares {
				shares = append(shares, uint16(share.Group))
			}
		}
	}

	return groups, shares
}

func TestQUICHellosMatchTheChromiumSource(t *testing.T) {
	source := measuredSource(t)
	if got, want := withoutGREASE(boringSSLDefaultSignatureAlgorithms), sourceCodepoints(t, source.Value("boringssl.verify_sigalgs")); !slices.Equal(got, want) {
		t.Fatalf("quic signature algorithms %#04x, kVerifySignatureAlgorithms of boringssl %s is %#04x", got, source.Revisions[chromesource.BoringSSL], want)
	}
	postQuantum := sourceCodepoints(t, source.Value("boringssl.post_quantum_groups"))
	if got := withoutGREASE(boringSSLPostQuantumGroups); !slices.Equal(got, postQuantum) {
		t.Fatalf("post-quantum groups %#04x, is_post_quantum_group of boringssl %s names %#04x", got, source.Revisions[chromesource.BoringSSL], postQuantum)
	}

	var chromeGroups, chromeShares []uint16
	for _, entry := range source.Value("tls.groups") {
		codepoint := sourceCodepoints(t, []string{entry})[0]
		chromeGroups = append(chromeGroups, codepoint)
		if strings.Contains(entry, "send_key_share=true") {
			chromeShares = append(chromeShares, codepoint)
		}
	}
	groups, shares := specGroups(ChromeWindows.quicClientHelloSpec(QUICHTTP3, []string{"h3"}))
	if !slices.Equal(groups, chromeGroups) || !slices.Equal(shares, chromeShares) {
		t.Fatalf("http3 groups %#04x shares %#04x, QuicCryptoClientConfigOwner sets kDefaultSSLSupportedGroups of chrome %s: %#04x shares %#04x", groups, shares, source.Version, chromeGroups, chromeShares)
	}

	defaults := sourceCodepoints(t, source.Value("boringssl.default_groups"))
	defaultShares := []uint16{defaults[0]}
	for _, group := range defaults[1:] {
		if slices.Contains(postQuantum, group) != slices.Contains(postQuantum, defaults[0]) {
			defaultShares = append(defaultShares, group)
			break
		}
	}
	groups, shares = specGroups(ChromeWindows.quicClientHelloSpec(QUICWebTransport, []string{"h3"}))
	if !slices.Equal(groups, defaults) || !slices.Equal(shares, defaultShares) {
		t.Fatalf("webtransport groups %#04x shares %#04x, boringssl %s defaults are %#04x with shares %#04x", groups, shares, source.Revisions[chromesource.BoringSSL], defaults, defaultShares)
	}
}

func TestHTTP3HelloCarriesTheSessionPoolTrustAnchors(t *testing.T) {
	source := measuredSource(t)
	http3 := specExtension(ChromeWindows.quicClientHelloSpec(QUICHTTP3, []string{"h3"}), trustAnchorsExtensionID)
	webTransport := specExtension(ChromeWindows.quicClientHelloSpec(QUICWebTransport, []string{"h3"}), trustAnchorsExtensionID)
	if webTransport != nil {
		t.Fatal("the webtransport hello carries trust_anchors, its crypto config sets none")
	}
	sends := sourceSendsTrustAnchors(source) && slices.Contains(source.Value("quiche.client_handshaker_calls"), "SSL_set1_requested_trust_anchors")
	if !sends {
		if http3 != nil {
			t.Fatalf("the http3 hello carries trust_anchors, chrome %s does not advertise them over quic", source.Version)
		}
		return
	}
	if http3 == nil || !bytes.Equal(http3.Data, trustAnchorsBody(t, source)) {
		t.Fatalf("the http3 hello lacks the trust_anchors that QuicChromiumClientSession::GetSSLConfig sets in chrome %s", source.Version)
	}
}

func TestEmbeddedTrustAnchorsAreTheRootStoreCertificates(t *testing.T) {
	source := measuredSource(t)
	want := source.Value("tls.trust_anchor_certs")
	got := make([]string, 0, len(chromeTrustAnchors))
	for _, anchor := range chromeTrustAnchors {
		sum := sha256.Sum256(anchor.certificate.Raw)
		got = append(got, chromesource.RelativeOID(anchor.id)+" "+hex.EncodeToString(sum[:]))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("trustanchors.pem holds %q, the root store of chrome %s names %q; run: go run ./internal/cmd/chromesource trustanchors %s trustanchors.pem", got, source.Version, want, source.Version)
	}
}

// chromeFeatureStates and chromeFeatureParams hold each feature and feature
// param read in the code the manifest covers, in the state this library
// implements. A snapshot that reads another one, drops one, or changes a state
// fails until the library follows it.
var chromeFeatureStates = map[string]string{
	"kAddTLSServerHandshakePadding":               "DISABLED",
	"kAdditionalDelayMainJob":                     "kDelayMainJob",
	"kAndroidDesktopUACPUArch":                    "DISABLED",
	"kAndroidDesktopUAModel":                      "DISABLED",
	"kAndroidDesktopUAPlatform":                   "DISABLED",
	"kAndroidDesktopUASpoofAsChromeOS":            "DISABLED",
	"kAsyncDnsQuicJob":                            "DISABLED",
	"kCloseQuicSessionsOnPreFreeze":               "DISABLED|ENABLED",
	"kCryptographyComplianceCnsa":                 "DISABLED",
	"kDiskCacheBackendExperiment":                 "DISABLED",
	"kEnableTLS13EarlyData":                       "DISABLED",
	"kEnableWebTransportDraft07":                  "DISABLED",
	"kExtendQuicHandshakeTimeout":                 "DISABLED",
	"kHappyEyeballsV2":                            "DISABLED|ENABLED",
	"kIgnoreIpMatching":                           "DISABLED",
	"kIgnoreQuicCryptoConfigMemoryPressure":       "ENABLED",
	"kIgnoreQuicCryptoConfigMemoryPressureForDoh": "ENABLED",
	"kJXLImageFormat":                             "ENABLED",
	"kLowerQuicMaxPacketSize":                     "DISABLED",
	"kMaintainConnectionsOnIpv6TempAddrChange":    "ENABLED",
	"kMigrateSessionsOnNetworkChangeV2":           "kMigrateSessionsOnNetworkChangeV2Default",
	"kNonMtcTrustAnchorIDs":                       "ENABLED",
	"kProactiveIpPoolingForInFlightJobs":          "DISABLED",
	"kQuicEnablePortMigration":                    "ENABLED",
	"kQuicLongerIdleConnectionTimeout":            "DISABLED",
	"kQuicSocketSendBufferSize":                   "DISABLED",
	"kReduceUserAgentMinorVersion":                "ENABLED",
	"kSuppressTLS12FalseStart":                    "ENABLED",
	"kTLSKeyExchangeECCPreferP384":                "DISABLED",
	"kTLSTrustAnchorIDs":                          "ENABLED",
	"kTryQuicByDefault":                           "ENABLED",
	"kUACHOverrideBlank":                          "DISABLED",
	"kUseNewAlpsCodepointHttp2":                   "ENABLED",
	"kUseNewAlpsCodepointQUIC":                    "ENABLED",
	"kVerifyMTCs":                                 "DISABLED",
	"kWebTransportCongestionControl":              "DISABLED",
}

var chromeFeatureParams = map[string]string{
	"kAddTLSServerHandshakePaddingBytes":           "0",
	"kAdditionalDelay":                             "kDefaultAdditionalDelay",
	"kDiskCacheBackendParam":                       "#if BUILDFLAG(ENABLE_DISK_CACHE_SQL_BACKEND) DiskCacheBackend::kSql",
	"kIdleTimeoutInSeconds":                        "30",
	"kIgnoreIpMatchingWhenFindingExistingSessions": "false",
	"kMaxIdleTimeBeforeCryptoHandshake":            "base::Seconds(quic::kInitialIdleTimeoutSecs)",
	"kNoIPQuicOption":                              `""`,
	"kPingIntervalInSeconds":                       "27",
	"kQuicConnectionOptions":                       `"ECCP"`,
	"kQuicHandshakeTimeout":                        "base::Seconds(quic::kMaxTimeForCryptoHandshakeSecs)",
	"kQuicMaxPacketSize":                           "quic::kDefaultMaxPacketSize",
	"kQuicOptions":                                 `"ORIG"`,
	"kQuicSocketSendBufferSizeParam":               "-1",
	"kWebTransportCongestionControlAlgorithm":      "quic::kCubicBytes",
}

// sourceDeclarations maps every feature or param the snapshot declares to its
// default, across all declaration lists.
func sourceDeclarations(source *chromesource.Snapshot, prefix, readPrefix string) map[string]string {
	declared := map[string]string{}
	for name, values := range source.Values {
		if !strings.HasPrefix(name, prefix) || strings.HasPrefix(name, readPrefix) {
			continue
		}
		for _, entry := range values {
			if key, value, ok := strings.Cut(entry, "="); ok {
				declared[key] = value
			}
		}
	}

	return declared
}

func assertReadsInState(t *testing.T, source *chromesource.Snapshot, kind, readPrefix string, declared, implemented map[string]string) {
	t.Helper()
	read := map[string]string{}
	for name, values := range source.Values {
		if strings.HasPrefix(name, readPrefix) {
			for _, value := range values {
				read[value] = strings.TrimPrefix(name, readPrefix)
			}
		}
	}
	if len(read) == 0 {
		t.Fatalf("the snapshot lists no %s read in the code the manifest covers", kind)
	}
	for name, path := range read {
		want, handled := implemented[name]
		if !handled {
			t.Fatalf("chrome %s reads the %s %s in %s; find what it changes and list it", source.Version, kind, name, path)
		}
		got, ok := declared[name]
		if !ok {
			t.Fatalf("chrome %s reads the %s %s in %s, and no manifest file declares it; add the file", source.Version, kind, name, path)
		}
		if got != want {
			t.Fatalf("chrome %s has the %s %s = %q, the library implements %q", source.Version, kind, name, got, want)
		}
	}
	for name := range implemented {
		if _, ok := read[name]; !ok {
			t.Fatalf("chrome %s no longer reads the %s %s; drop it from the list", source.Version, kind, name)
		}
	}
}

func TestHelloFeaturesAreInTheStateTheLibraryImplements(t *testing.T) {
	source := measuredSource(t)
	assertReadsInState(t, source, "feature", chromesource.FeatureReadPrefix, sourceDeclarations(source, "features.", chromesource.FeatureReadPrefix), chromeFeatureStates)
	assertReadsInState(t, source, "feature param", chromesource.ParamReadPrefix, sourceDeclarations(source, "params.", chromesource.ParamReadPrefix), chromeFeatureParams)
}

// members maps a member to the anchors that set it, or to nil when the hello
// does not depend on it; "anchor=Type.member" names another member it sets.
type configReads struct {
	typeName string
	reads    []string
	members  map[string][]string
}

var chromeConfigReads = []configReads{
	// CommonConnectJobParams values come from tls.session_params.
	{"SSLConfig", []string{"tls.ssl_config_reads"}, map[string][]string{
		"alpn_protos":               {"tls.connect_job_params", "tls.force_http11"},
		"application_settings":      {"tls.connect_job_params"},
		"early_data_enabled":        {"tls.connect_job_params", "tls.ssl_connect"},
		"ech_config_list":           {"tls.ssl_connect"},
		"server_padding_to_request": {"tls.ssl_connect"},
		"trust_anchor_ids":          {"tls.ssl_connect"},
		// Set only by tests.
		"require_ecdhe":                           nil,
		"version_min_override":                    nil,
		"version_max_override":                    nil,
		"disable_post_handshake_peek_for_testing": nil,
		// The session cache key and client certificates.
		"privacy_mode":              nil,
		"network_anonymization_key": nil,
		"proxy_chain":               nil,
		"proxy_chain_index":         nil,
		"session_usage":             nil,
		// Renegotiation and certificate verification, after the hello.
		"renego_allowed_default":    nil,
		"renego_allowed_for_protos": nil,
		"ignore_certificate_errors": nil,
		"GetCertVerifyFlags":        nil,
		"IsAllowedBadCert":          nil,
	}},
	{"SSLClientContext", []string{"tls.context_reads"}, map[string][]string{
		"GetEchMode": {"tls.client_context_ech_mode", "tls.ech_mode=SSLConfigServiceMojo.GetEchMode"},
		// Listed under SSLContextConfig.
		"config": nil,
		// The library keeps its own session cache.
		"ssl_client_session_cache": nil,
		// After the hello.
		"cert_verifier":            nil,
		"transport_security_state": nil,
		"sct_auditing_delegate":    nil,
		"GetClientCertificate":     nil,
	}},
	// The mojo defaults are in tls.context_config_mojom.
	{"SSLContextConfig", []string{"tls.context_config_reads"}, map[string][]string{
		"version_min":                 {"tls.context_config", "tls.context_config_mojo"},
		"version_max":                 {"tls.context_config", "tls.context_config_mojo"},
		"disabled_cipher_suites":      {"tls.context_config", "tls.context_config_mojo"},
		"tls13_cipher_prefer_aes_256": {"tls.context_config", "tls.context_config_mojo"},
		"GetSupportedGroups":          {"tls.context_groups", "tls.context_config_mojo=SSLContextConfig.supported_named_groups"},
	}},
	{"QuicSSLConfig", []string{"quiche.tls_connection_config_reads", "quiche.client_handshaker_config_reads"}, map[string][]string{
		"early_data_enabled":         {"quiche.quic_ssl_config"},
		"signing_algorithm_prefs":    {"quiche.quic_ssl_config"},
		"disable_ticket_support":     {"quiche.quic_ssl_config"},
		"ech_config_list":            {"quiche.quic_ssl_config", "quic.session_ssl_config"},
		"ech_grease_enabled":         {"quiche.quic_ssl_config", "quic.session_ssl_config"},
		"reject_unusable_ech_config": {"quiche.quic_ssl_config", "quic.session_ssl_config"},
		"trust_anchor_ids":           {"quiche.quic_ssl_config", "quic.session_ssl_config"},
		"server_padding_to_request":  {"quiche.quic_ssl_config", "quic.session_ssl_config"},
	}},
}

// nil marks a callee that only reads or stores the config.
var chromeConfigHandoffs = map[string][]string{
	"SSLConfig ConfigureAlpn":                   {"tls.connect_job_params"},
	"SSLConfig MakeSSLSocketParams":             {"tls.connect_job_params"},
	"SSLConfig SupportedProtocolsFromSSLConfig": {"tls.connect_job_params"},
	"SSLConfig MaybeForceHTTP11":                {"tls.force_http11"},
	// Read back in tls.ssl_connect.
	"SSLConfig base::MakeRefCounted<SSLSocketParams>": nil,
	// Proxy TLS.
	"SSLConfig base::MakeRefCounted<HttpProxySocketParams>": nil,
	// Reads are in tls.ssl_config_reads.
	"SSLConfig CreateSSLClientSocket": nil,
}

func manifestHolds(name string) bool {
	return slices.ContainsFunc(chromesource.Manifest, func(anchor chromesource.Anchor) bool { return anchor.Name == name })
}

func TestConfigReadsComeFromAnchoredCode(t *testing.T) {
	source := measuredSource(t)
	for _, config := range chromeConfigReads {
		var read []string
		for _, name := range config.reads {
			read = append(read, source.Value(name)...)
		}
		if len(read) == 0 {
			t.Fatalf("the snapshot lists no %s member read under %v", config.typeName, config.reads)
		}
		for _, member := range read {
			anchors, listed := config.members[member]
			if !listed {
				t.Fatalf("chrome %s reads %s.%s; anchor the code that sets it and list it", source.Version, config.typeName, member)
			}
			for _, entry := range anchors {
				name, want, explicit := strings.Cut(entry, "=")
				if !explicit {
					want = config.typeName + "." + member
				}
				if !manifestHolds(name) {
					t.Fatalf("%s.%s is listed as set under %s, which the manifest does not hold", config.typeName, member, name)
				}
				if !slices.Contains(source.Value(chromesource.ConfigSetPrefix+name), want) {
					t.Fatalf("%s.%s is listed as set under %s, whose code does not set %s", config.typeName, member, name, want)
				}
			}
		}
		for member := range config.members {
			if !slices.Contains(read, member) {
				t.Fatalf("chrome %s no longer reads %s.%s; drop it from the list", source.Version, config.typeName, member)
			}
		}
		for name, sets := range source.Values {
			anchor, ok := strings.CutPrefix(name, chromesource.ConfigSetPrefix)
			if !ok {
				continue
			}
			for _, set := range sets {
				member, ok := strings.CutPrefix(set, config.typeName+".")
				anchors := config.members[member]
				if ok && anchors != nil && !slices.ContainsFunc(anchors, func(entry string) bool { return strings.HasPrefix(entry+"=", anchor+"=") }) {
					t.Fatalf("%s sets %s, which is not listed under it", anchor, set)
				}
			}
		}
	}
}

func TestConfigHandoffsAreListed(t *testing.T) {
	source := measuredSource(t)
	var handed []string
	for name, handoffs := range source.Values {
		anchor, ok := strings.CutPrefix(name, chromesource.ConfigHandoffPrefix)
		if !ok {
			continue
		}
		for _, handoff := range handoffs {
			anchors, listed := chromeConfigHandoffs[handoff]
			if !listed {
				t.Fatalf("%s hands a whole config to %s; anchor that callee's body or list it as one that only reads or stores it", anchor, handoff)
			}
			for _, name := range anchors {
				if !manifestHolds(name) {
					t.Fatalf("%s is listed under %s, which the manifest does not hold", handoff, name)
				}
			}
			handed = append(handed, handoff)
		}
	}
	for handoff := range chromeConfigHandoffs {
		if !slices.Contains(handed, handoff) {
			t.Fatalf("no anchored code hands a config to %s any more; drop it from the list", handoff)
		}
	}
}

func TestGoogleConnectionOptionsMatchTheChromiumSource(t *testing.T) {
	source := measuredSource(t)
	want := sourceDeclarations(source, "params.", chromesource.ParamReadPrefix)["kQuicOptions"]
	if got := strconv.Quote(string(chromeGoogleConnectionOptions)); got != want {
		t.Fatalf("google_connection_options %s, kQuicOptions of chrome %s defaults to %s", got, source.Version, want)
	}
}

// optionalAnchors may be absent from the measured snapshot: they hold values of
// other Chrome versions that a test reads when present.
var optionalAnchors = []string{"tls.verify_prefs_mldsa"}

func TestSnapshotHasEveryAnchor(t *testing.T) {
	source := measuredSource(t)
	for name, reason := range source.Missing {
		if !slices.Contains(optionalAnchors, name) {
			t.Fatalf("chrome %s snapshot lost %s: %s; fix its manifest entry", source.Version, name, reason)
		}
	}
}
