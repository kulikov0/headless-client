package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/kulikov0/headless-client/internal/wire"
)

type group struct {
	transport helloTransport
	target    string
	hellos    []*wire.Hello
}

type helloField struct {
	name   string
	render func(*wire.Hello) string
}

var (
	cipherOrderField    = helloField{"cipher order", cipherOrder}
	extensionOrderField = helloField{"extension order", extensionOrder}
	orderFields         = []helloField{extensionOrderField, cipherOrderField}
)

var helloFields = []helloField{
	{"ja4", (*wire.Hello).JA4},
	{"ja4 without sigalg grease", (*wire.Hello).JA4WithoutSignatureGREASE},
	{"record version", func(hello *wire.Hello) string { return prefixedHex(hello.RecordVersion) }},
	{"hello version", func(hello *wire.Hello) string { return prefixedHex(hello.HelloVersion) }},
	{"session id len", func(hello *wire.Hello) string { return strconv.Itoa(hello.SessionIDLen) }},
	{"cipher count", func(hello *wire.Hello) string { return strconv.Itoa(len(hello.CipherSuites)) }},
	cipherOrderField,
	{"extension count", func(hello *wire.Hello) string { return strconv.Itoa(len(hello.Extensions)) }},
	{"extension set", func(hello *wire.Hello) string {
		return renderHex(ascending(wire.WithoutGREASE(hello.ExtensionTypes())), 4)
	}},
	extensionOrderField,
	{"supported versions", func(hello *wire.Hello) string {
		return renderHex(wire.WithoutGREASE(hello.SupportedVersions), 4)
	}},
	{"supported groups", func(hello *wire.Hello) string {
		return renderHex(wire.WithoutGREASE(hello.SupportedGroups), 4)
	}},
	{"key share", renderKeyShare},
	{"signature algorithms", func(hello *wire.Hello) string { return renderGREASE(hello.SignatureAlgorithms) }},
	{"alpn", func(hello *wire.Hello) string {
		if len(hello.ALPN) == 0 {
			return "-"
		}

		return strings.Join(hello.ALPN, " ")
	}},
	{"point formats", func(hello *wire.Hello) string { return renderHex(hello.PointFormats, 2) }},
	{"compression", func(hello *wire.Hello) string { return renderHex(hello.CompressionMethods, 2) }},
	{"use srtp", func(hello *wire.Hello) string { return renderHex(hello.UseSRTPProfiles, 4) }},
	{"extension bodies", renderExtensionBodies},
	{"transport parameters", renderTransportParameters},
}

func renderExtensionBodies(hello *wire.Hello) string {
	return renderMap(hello.Print().Bodies)
}

func renderTransportParameters(hello *wire.Hello) string {
	return renderMap(hello.Print().TransportParameters)
}

func renderMap(values map[string]string) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+values[key])
	}
	if len(parts) == 0 {
		return "-"
	}

	return strings.Join(parts, " ")
}

func versionLayouts(hellos []*wire.Hello) string {
	var layouts []string
	for _, hello := range hellos {
		if layout := hello.Print().VersionInformation; layout != "" && !slices.Contains(layouts, layout) {
			layouts = append(layouts, layout)
		}
	}
	sort.Strings(layouts)
	if len(layouts) == 0 {
		return "-"
	}

	return strings.Join(layouts, " ")
}

func renderGREASE(values []uint16) string {
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = fmt.Sprintf("%04x", value)
		if wire.IsGREASE(value) {
			parts[i] = "GREASE"
		}
	}
	if len(parts) == 0 {
		return "-"
	}

	return strings.Join(parts, " ")
}

func main() {
	sni := flag.String("sni", "", "only consider hellos whose target contains this string")
	targetA := flag.String("a", "", "diff this target of the first role against -b")
	targetB := flag.String("b", "", "diff this target of the second role against -a")
	clientOnly := flag.Bool("client-only", true, "ignore server hellos")
	fingerprint := flag.String("fingerprint", "", "write the distinct hello prints of the browser role to this JSON file")
	webTransport := flag.String("webtransport", "", "with -fingerprint, file the quic hellos to this host as WebTransport")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: wirediff [-sni HOST] <pcap|capture-dir>...")
		fmt.Fprintln(os.Stderr, "one capture prints a summary, two capture roles print a summary and a diff")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}

	var paths []string
	for _, argument := range flag.Args() {
		expanded, err := expandCaptures(argument)
		if err != nil {
			fail("%v", err)
		}
		paths = append(paths, expanded...)
	}

	var roles []*roleCapture
	for _, path := range paths {
		capture, err := readCapture(roleName(path), path)
		if err != nil {
			fail("%s: %v", path, err)
		}
		roles = append(roles, capture)
	}

	if *fingerprint != "" {
		if err := writeFingerprint(*fingerprint, roles, *sni, *webTransport); err != nil {
			fail("%v", err)
		}
		return
	}

	writer := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	grouped := make([]map[string]*group, len(roles))
	sessions := make([]map[string]*sessionGroup, len(roles))
	for i, role := range roles {
		grouped[i] = groupHellos(role, *sni, *clientOnly)
		sessions[i] = groupSessions(role, *sni)
		summarize(writer, role, grouped[i])
		summarizeSessions(writer, role, sessions[i])
	}
	writer.Flush()

	if len(roles) != 2 {
		return
	}

	if *targetA != "" || *targetB != "" {
		left := selectGroup(grouped[0], *targetA)
		right := selectGroup(grouped[1], *targetB)
		leftSessions := selectSessionGroup(sessions[0], *targetA)
		rightSessions := selectSessionGroup(sessions[1], *targetB)
		if (left == nil || right == nil) && (leftSessions == nil || rightSessions == nil) {
			fail("no target matches -a %q in %s and -b %q in %s", *targetA, roles[0].name, *targetB, roles[1].name)
		}
		if left != nil && right != nil {
			fmt.Printf("\ndiff %s %s %s <-> %s %s %s\n",
				roles[0].name, left.transport, left.target, roles[1].name, right.transport, right.target)
			diff(writer, left, right)
			writer.Flush()
		}
		if leftSessions != nil && rightSessions != nil {
			fmt.Printf("\ndiff %s %s %s <-> %s %s %s\n",
				roles[0].name, leftSessions.protocol, leftSessions.target,
				roles[1].name, rightSessions.protocol, rightSessions.target)
			diffSessions(writer, leftSessions, rightSessions)
			writer.Flush()
		}
		return
	}

	shared := commonTargets(grouped[0], grouped[1])
	sharedSessions := commonTargets(sessions[0], sessions[1])
	if len(shared) == 0 && len(sharedSessions) == 0 {
		fmt.Printf("\nno target reached by both roles, pick them with -a and -b\n")
		return
	}
	for _, target := range shared {
		fmt.Printf("\ndiff %s <-> %s   %s\n", roles[0].name, roles[1].name, target)
		diff(writer, grouped[0][target], grouped[1][target])
		writer.Flush()
	}
	for _, target := range sharedSessions {
		fmt.Printf("\ndiff %s <-> %s   %s\n", roles[0].name, roles[1].name, target)
		diffSessions(writer, sessions[0][target], sessions[1][target])
		writer.Flush()
	}
}

// writeFingerprint merges the browser roles of the given captures, which must
// come from one build, and fails without a hello the capture tests compare.
func writeFingerprint(path string, roles []*roleCapture, sni, webTransport string) error {
	var fixture wire.CaptureFixture
	for _, role := range roles {
		if role.name != "browser" {
			continue
		}
		var manifest struct {
			Browser string `json:"browser"`
		}
		directory := filepath.Dir(role.path)
		data, err := os.ReadFile(filepath.Join(directory, "manifest.json"))
		if err != nil {
			return fmt.Errorf("%v; the fixture names the build the manifest records", err)
		}
		if err := json.Unmarshal(data, &manifest); err != nil {
			return fmt.Errorf("%s: %v", filepath.Join(directory, "manifest.json"), err)
		}
		browser := strings.TrimSpace(manifest.Browser)
		if browser == "" {
			return fmt.Errorf("%s names no browser build", filepath.Join(directory, "manifest.json"))
		}
		if len(fixture.Captures) > 0 && browser != fixture.Browser {
			return fmt.Errorf("%s holds %q, the other captures %q", directory, browser, fixture.Browser)
		}
		fixture.Browser = browser
		fixture.Captures = append(fixture.Captures, filepath.Base(directory))
		for _, observed := range role.observations {
			if observed.hello.Kind != wire.HelloTLSClient || (sni != "" && !strings.Contains(observed.target, sni)) {
				continue
			}
			switch {
			case observed.transport == transportQUIC && webTransport != "" && observed.target == webTransport:
				fixture.WebTransport.Add(observed.hello.Print())
			case observed.transport == transportQUIC:
				fixture.QUIC.Add(observed.hello.Print())
			default:
				fixture.TLS.Add(observed.hello.Print())
			}
		}
	}
	if len(fixture.Captures) == 0 {
		return fmt.Errorf("no browser role to fingerprint")
	}
	for _, required := range []struct {
		name   string
		prints []wire.Print
	}{
		{"fresh tcp", fixture.TLS.Fresh}, {"resumed tcp", fixture.TLS.Resumed}, {"fresh quic", fixture.QUIC.Fresh},
		{"fresh webtransport", fixture.WebTransport.Fresh},
	} {
		if len(required.prints) == 0 {
			return fmt.Errorf("the browser role has no %s hello; add a capture that has one", required.name)
		}
	}
	for _, section := range []struct {
		name    string
		layouts []string
	}{{"quic", fixture.QUIC.VersionLayouts}, {"webtransport", fixture.WebTransport.VersionLayouts}} {
		if !everyGREASEPosition(section.layouts) {
			return fmt.Errorf("the %s hellos show version_information layouts %q, without the GREASE version at every position; capture more connections", section.name, section.layouts)
		}
	}
	data, err := json.MarshalIndent(fixture, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// everyGREASEPosition reports whether the layouts show the GREASE version at
// each index of the other versions, where quiche puts it at random.
func everyGREASEPosition(layouts []string) bool {
	positions := map[int]map[int]bool{}
	for _, layout := range layouts {
		_, versions, _ := strings.Cut(layout, "|")
		words := strings.Split(versions, ",")
		if index := slices.Index(words, "G"); index >= 0 {
			if positions[len(words)] == nil {
				positions[len(words)] = map[int]bool{}
			}
			positions[len(words)][index] = true
		}
	}
	for count, seen := range positions {
		if len(seen) < count {
			return false
		}
	}

	return true
}

func fail(format string, arguments ...any) {
	fmt.Fprintf(os.Stderr, "wirediff: "+format+"\n", arguments...)
	os.Exit(1)
}

func groupHellos(role *roleCapture, sni string, clientOnly bool) map[string]*group {
	groups := map[string]*group{}
	for _, observed := range role.observations {
		if clientOnly && observed.hello.Kind != wire.HelloTLSClient && observed.hello.Kind != wire.HelloDTLSClient {
			continue
		}
		if sni != "" && !strings.Contains(observed.target, sni) {
			continue
		}
		key := string(observed.transport) + " " + observed.target
		existing, known := groups[key]
		if !known {
			existing = &group{transport: observed.transport, target: observed.target}
			groups[key] = existing
		}
		existing.hellos = append(existing.hellos, observed.hello)
	}

	return groups
}

func summarize(writer *tabwriter.Writer, role *roleCapture, groups map[string]*group) {
	fmt.Fprintf(writer, "role %s\t%s\t%d tcp flows\t%d udp datagrams\n",
		role.name, role.path, role.tcpFlows, role.udpDatagrams)
	if len(groups) == 0 {
		fmt.Fprintf(writer, "  no client hellos\t\t\t\n")
		return
	}
	for _, key := range sortedKeys(groups) {
		current := groups[key]
		fmt.Fprintf(writer, "  %s\t%s\t%d hellos\t%s\n",
			current.transport, current.target, len(current.hellos),
			strings.Join(distinctValues(current.hellos, (*wire.Hello).JA4), " "))
		for _, field := range orderFields {
			fmt.Fprintf(writer, "    %s\t%d distinct of %d\t%s\t\n",
				field.name, len(distinctValues(current.hellos, field.render)), len(current.hellos),
				orderVerdict(current.hellos, field.render))
		}
	}
}

func orderVerdict(hellos []*wire.Hello, key func(*wire.Hello) string) string {
	switch {
	case len(hellos) < 2:
		return "unknown"
	case len(distinctValues(hellos, key)) > 1:
		return "shuffled"
	}

	return "stable"
}

func extensionOrder(hello *wire.Hello) string {
	return renderHex(wire.WithoutGREASE(hello.ExtensionTypes()), 4)
}

func cipherOrder(hello *wire.Hello) string {
	return renderHex(wire.WithoutGREASE(hello.CipherSuites), 4)
}

func selectGroup(groups map[string]*group, pattern string) *group {
	var best *group
	for _, key := range sortedKeys(groups) {
		if !strings.Contains(key, pattern) {
			continue
		}
		if best == nil || len(groups[key].hellos) > len(best.hellos) {
			best = groups[key]
		}
	}

	return best
}

// compareSets returns the values each side has and the other lacks.
func compareSets(left, right []string) (onlyLeft, onlyRight []string) {
	for _, value := range left {
		if !slices.Contains(right, value) {
			onlyLeft = append(onlyLeft, value)
		}
	}
	for _, value := range right {
		if !slices.Contains(left, value) {
			onlyRight = append(onlyRight, value)
		}
	}

	return onlyLeft, onlyRight
}

func distinctValues(hellos []*wire.Hello, key func(*wire.Hello) string) []string {
	seen := map[string]bool{}
	var values []string
	for _, hello := range hellos {
		value := key(hello)
		if seen[value] {
			continue
		}
		seen[value] = true
		values = append(values, value)
	}

	return values
}

// perConnection fields change on every Chrome connection by design, so they
// show the first hello and the stability verdicts judge them.
var perConnection = map[string]bool{"ja4": true, "extension order": true}

func diff(writer *tabwriter.Writer, left, right *group) {
	for _, field := range helloFields {
		if perConnection[field.name] {
			report(writer, field.name, field.render(left.hellos[0]), field.render(right.hellos[0]))
			continue
		}
		onlyLeft, onlyRight := compareSets(distinctValues(left.hellos, field.render), distinctValues(right.hellos, field.render))
		if len(onlyLeft) == 0 && len(onlyRight) == 0 {
			shared := strings.Join(distinctValues(left.hellos, field.render), " | ")
			report(writer, field.name, shared, shared)
			continue
		}
		report(writer, field.name, "only here: "+strings.Join(onlyLeft, " | "), "only here: "+strings.Join(onlyRight, " | "))
	}
	for _, field := range orderFields {
		report(writer, field.name+" stability",
			orderVerdict(left.hellos, field.render), orderVerdict(right.hellos, field.render))
	}
	report(writer, "version information layouts", versionLayouts(left.hellos), versionLayouts(right.hellos))
}

func report(writer *tabwriter.Writer, field, left, right string) {
	if left == right {
		fmt.Fprintf(writer, "  %s\tSAME\t%s\n", field, left)
		return
	}
	fmt.Fprintf(writer, "  %s\tDIFF\t%s\n", field, left)
	fmt.Fprintf(writer, "  \t\t%s\n", right)
}

func commonTargets[Group any](left, right map[string]Group) []string {
	var shared []string
	for _, key := range sortedKeys(left) {
		if _, ok := right[key]; ok {
			shared = append(shared, key)
		}
	}

	return shared
}

func sortedKeys[Group any](groups map[string]Group) []string {
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	return keys
}

func renderHex[Value uint8 | uint16](values []Value, width int) string {
	if len(values) == 0 {
		return "-"
	}
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = fmt.Sprintf("%0*x", width, value)
	}

	return strings.Join(parts, " ")
}

func prefixedHex(value uint16) string {
	return fmt.Sprintf("0x%04x", value)
}

func ascending(values []uint16) []uint16 {
	sorted := append([]uint16(nil), values...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	return sorted
}

func renderKeyShare(hello *wire.Hello) string {
	var parts []string
	for i, group := range hello.KeyShareGroups {
		if wire.IsGREASE(group) {
			continue
		}
		parts = append(parts, fmt.Sprintf("%04x/%d", group, hello.KeyShareLengths[i]))
	}
	if len(parts) == 0 {
		return "-"
	}

	return strings.Join(parts, " ")
}
