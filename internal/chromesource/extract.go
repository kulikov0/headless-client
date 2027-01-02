package chromesource

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type Kind int

const (
	KindVersion Kind = iota
	KindDefines
	KindCString
	KindIdentList
	KindRegionIdents
	KindStructList
	KindStringList
	KindFeatures
	KindFeatureParams
	KindBlinkRuntimeFeatures
	KindQuicheFlags
	KindGNArg
	KindTrustAnchorIDs
	KindTrustAnchorCerts
	KindCalls
	KindLines
	KindCapture
	KindGNList
	KindRegionStrings
	KindGRDMessage
	KindRegion
	KindFile
)

type Anchor struct {
	Name   string
	Repo   Repo
	Path   string
	Kind   Kind
	Symbol string
	Tokens string
}

type defines map[string]uint64

// TrustAnchor is one root store entry that carries a trust anchor ID.
type TrustAnchor struct {
	ID     []byte
	SHA256 string
}

var (
	featureState  = regexp.MustCompile(`FEATURE_(ENABLED|DISABLED)_BY_DEFAULT`)
	featureName   = regexp.MustCompile(`\bk\w+`)
	featureRead   = regexp.MustCompile(`IsEnabled\(\s*(?:\w+::)*(k\w+)\s*\)`)
	paramRead     = regexp.MustCompile(`\b(k\w+)\.Get\(\)`)
	quicheFlag    = regexp.MustCompile(`QUICHE_FLAG\(\s*\w+\s*,\s*(\w+)\s*,\s*(\w+)\s*,\s*(\w+)\s*,`)
	sslCall       = regexp.MustCompile(`\b(SSL_(?:CTX_)?(?:set1?|enable)_\w+)\s*\(`)
	trustAnchorID = regexp.MustCompile(`trust_anchor_id:\s*"((?:\\x[0-9a-fA-F]{2})+)"`)
	anchorBlock   = regexp.MustCompile(`(?m)^(trust_anchors|additional_certs) \{`)
	tlsAnchorFlag = regexp.MustCompile(`(?m)^\s*tls_trust_anchor:\s*true\s*$`)
	escapedByte   = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
	identifier    = regexp.MustCompile(`[A-Za-z_]\w*`)
	versionField  = regexp.MustCompile(`(?m)^(MAJOR|MINOR|BUILD|PATCH)=(\d+)$`)
	gnString      = regexp.MustCompile(`"([^"]*)"`)
	grdPak        = regexp.MustCompile(`<output filename="[^"]*_([^"_]+)\.pak" type="data_package" lang="([^"]+)"`)
	grdXTB        = regexp.MustCompile(`<file path="([^"]+\.xtb)" lang="([^"]+)"`)
)

var paramDeclaration = regexp.MustCompile(`\bBASE_FEATURE(?:_ENUM)?_PARAM\(|\bFeatureParam<[^;{]*>\s+(k\w+)\s*\{`)

var (
	runtimeName          = regexp.MustCompile(`\bname:\s*"(\w+)"`)
	runtimeBaseFeature   = regexp.MustCompile(`\bbase_feature:\s*"(\w+)"`)
	runtimeBaseStatus    = regexp.MustCompile(`\bbase_feature_status:\s*"(\w+)"`)
	runtimeStatusString  = regexp.MustCompile(`\bstatus:\s*"(\w*)"`)
	runtimeStatusByOS    = regexp.MustCompile(`\bstatus:\s*\{([^}]*)\}`)
	runtimeStatusOSValue = regexp.MustCompile(`"(\w*)"\s*(?:,|$)`)
)

func (k Kind) watched() bool {
	return k == KindRegion || k == KindFile
}

func (d defines) resolve(token string) string {
	if value, ok := d[token]; ok {
		return fmt.Sprintf("0x%04x %s", value, token)
	}

	return token
}

// extract fails on an empty result as on an unmatched anchor, so every lost
// value lands in Snapshot.Missing.
func extract(anchor Anchor, text []byte, table defines) ([]string, error) {
	values, err := extractKind(anchor, string(text), table)
	if err == nil && len(values) == 0 {
		err = fmt.Errorf("%s extracted no value", anchor.Name)
	}

	return values, err
}

func extractKind(anchor Anchor, source string, table defines) ([]string, error) {
	switch anchor.Kind {
	case KindVersion:
		return extractVersion(source)
	case KindDefines:
		return extractDefines(source, anchor.Symbol, table), nil
	case KindCString:
		return extractCString(source, anchor.Symbol)
	case KindIdentList:
		return extractIdentList(source, anchor.Symbol, anchor.Tokens, table)
	case KindRegionIdents:
		return extractRegionIdents(source, anchor.Symbol, anchor.Tokens, table)
	case KindStructList:
		return extractStructList(source, anchor.Symbol, table)
	case KindStringList:
		return extractStringList(source, anchor.Symbol)
	case KindFeatures:
		return extractFeatures(source)
	case KindFeatureParams:
		return extractFeatureParams(source)
	case KindBlinkRuntimeFeatures:
		return extractBlinkRuntimeFeatures(source)
	case KindQuicheFlags:
		return extractQuicheFlags(source)
	case KindGNArg:
		return extractGNArg(source, anchor.Symbol)
	case KindTrustAnchorIDs:
		return extractTrustAnchorIDs(source)
	case KindTrustAnchorCerts:
		anchors, err := TrustAnchors(source)
		if err != nil || len(anchors) == 0 {
			return nil, fmt.Errorf("no trust anchor: %v", err)
		}
		out := make([]string, 0, len(anchors))
		for _, anchor := range anchors {
			out = append(out, RelativeOID(anchor.ID)+" "+anchor.SHA256)
		}
		return out, nil
	case KindCalls:
		return extractCalls(source)
	case KindLines:
		return extractLines(source, anchor.Symbol)
	case KindCapture:
		return extractCapture(source, anchor.Symbol)
	case KindGNList:
		return extractGNList(source, anchor.Symbol)
	case KindRegionStrings:
		region, err := Region(source, anchor.Symbol)
		if err != nil {
			return nil, err
		}
		return stringLiterals(region), nil
	case KindRegion:
		region, err := Region(source, anchor.Symbol)
		if err != nil {
			return nil, err
		}
		return []string{digest(region)}, nil
	case KindFile:
		return []string{digest(source)}, nil
	}

	return nil, fmt.Errorf("unknown kind %d", anchor.Kind)
}

func digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:8])
}

func extractVersion(source string) ([]string, error) {
	fields := map[string]string{}
	for _, match := range versionField.FindAllStringSubmatch(source, -1) {
		fields[match[1]] = match[2]
	}
	if len(fields) != 4 {
		return nil, fmt.Errorf("chrome/VERSION has %d of 4 fields", len(fields))
	}

	return []string{fields["MAJOR"] + "." + fields["MINOR"] + "." + fields["BUILD"] + "." + fields["PATCH"]}, nil
}

func extractDefines(source, prefix string, table defines) []string {
	pattern := regexp.MustCompile(`(?m)^#\s*define\s+(` + regexp.QuoteMeta(prefix) + `\w*)\s+(0x[0-9a-fA-F]+|\d+)\b`)
	type entry struct {
		name  string
		value uint64
	}
	var entries []entry
	for _, match := range pattern.FindAllStringSubmatch(source, -1) {
		value, err := strconv.ParseUint(match[2], 0, 64)
		if err != nil {
			continue
		}
		table[match[1]] = value
		entries = append(entries, entry{match[1], value})
	}
	slices.SortStableFunc(entries, func(a, b entry) int {
		if a.value != b.value {
			return int(a.value) - int(b.value)
		}
		return strings.Compare(a.name, b.name)
	})
	out := make([]string, 0, len(entries))
	for _, current := range entries {
		out = append(out, fmt.Sprintf("0x%04x %s", current.value, current.name))
	}

	return out
}

func extractCString(source, name string) ([]string, error) {
	pattern := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\s*\[\]\s*=`)
	location := pattern.FindStringIndex(source)
	if location == nil {
		return nil, fmt.Errorf("no %s", name)
	}
	end := statementEnd(source, location[1])
	literals := stringLiterals(source[location[1]:end])
	if len(literals) == 0 {
		return nil, fmt.Errorf("%s holds no string literal", name)
	}

	return []string{strings.Join(literals, "")}, nil
}

func extractIdentList(source, name, tokens string, table defines) ([]string, error) {
	inner, err := initializer(source, name)
	if err != nil {
		return nil, err
	}
	return identTokens(inner, name, tokens, table)
}

func extractRegionIdents(source, pattern, tokens string, table defines) ([]string, error) {
	region, err := Region(source, pattern)
	if err != nil {
		return nil, err
	}

	return identTokens(region, pattern, tokens, table)
}

func identTokens(text, name, tokens string, table defines) ([]string, error) {
	tokenPattern := identifier
	if tokens != "" {
		tokenPattern = regexp.MustCompile(`\b` + tokens + `\b`)
	}
	var out []string
	for _, token := range tokenPattern.FindAllString(stripComments(text), -1) {
		out = append(out, table.resolve(token))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s holds no identifier", name)
	}

	return out, nil
}

func extractStructList(source, name string, table defines) ([]string, error) {
	inner, err := initializer(source, name)
	if err != nil {
		return nil, err
	}
	inner = stripComments(inner)
	var out []string
	for index := 0; index < len(inner); index++ {
		if inner[index] != '{' {
			continue
		}
		end := matching(inner, index)
		if end < 0 {
			return nil, fmt.Errorf("unbalanced entry in %s", name)
		}
		var fields []string
		for _, part := range topLevelFields(inner[index+1 : end]) {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if key, value, ok := strings.Cut(part, "="); ok {
				fields = append(fields, strings.TrimPrefix(strings.TrimSpace(key), ".")+"="+table.resolve(strings.TrimSpace(value)))
				continue
			}
			fields = append(fields, table.resolve(part))
		}
		out = append(out, strings.Join(fields, " "))
		index = end
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s holds no entry", name)
	}

	return out, nil
}

func extractStringList(source, name string) ([]string, error) {
	pattern := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\s*=\s*\{`)
	location := pattern.FindStringIndex(source)
	if location == nil {
		return nil, fmt.Errorf("no %s", name)
	}
	end := matching(source, location[1]-1)
	if end < 0 {
		return nil, fmt.Errorf("unbalanced %s", name)
	}
	out := stringLiterals(source[location[1]:end])
	if len(out) == 0 {
		return nil, fmt.Errorf("%s holds no string", name)
	}

	return out, nil
}

// extractGRDMessage reads a grit message for every pak locale of a .grd: its
// translation in the .xtb of the pak's language, or the message itself for a
// language without one, as grit falls back to the source text.
func extractGRDMessage(read func(path string) ([]byte, error), grdPath, grd, name string) ([]string, error) {
	message := regexp.MustCompile(`(?s)<message name="` + regexp.QuoteMeta(name) + `"[^>]*>\s*(.*?)\s*</message>`).FindStringSubmatch(grd)
	if message == nil {
		return nil, fmt.Errorf("no message %s", name)
	}
	translation := regexp.MustCompile(`<translation id="` + regexp.QuoteMeta(name) + `">([^<]*)</translation>`)
	translated := map[string]string{}
	for _, file := range grdXTB.FindAllStringSubmatch(grd, -1) {
		data, err := read(path.Join(path.Dir(grdPath), file[1]))
		if err != nil {
			return nil, err
		}
		if match := translation.FindSubmatch(data); match != nil {
			translated[file[2]] = string(match[1])
		}
	}
	// The regexes do not evaluate <if expr> blocks, so a locale whose branches
	// give it two values fails instead of taking one by chance.
	values := map[string]string{}
	var out []string
	for _, pak := range grdPak.FindAllStringSubmatch(grd, -1) {
		value, ok := translated[pak[2]]
		if !ok {
			value = message[1]
		}
		if other, seen := values[pak[1]]; seen {
			if other != value {
				return nil, fmt.Errorf("%s packs %s twice, as %q and %q", grdPath, pak[1], other, value)
			}
			continue
		}
		values[pak[1]] = value
		out = append(out, pak[1]+"="+value)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no data_package output")
	}
	slices.Sort(out)

	return out, nil
}

// extractGNList reads the string literals of a GN list assignment,
// `name = [ ... ]`, and not its `+=` or `-=` updates.
func extractGNList(source, name string) ([]string, error) {
	location := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(name) + `\s*=\s*\[`).FindStringIndex(source)
	if location == nil {
		return nil, fmt.Errorf("no %s", name)
	}
	end := matching(source, location[1]-1)
	if end < 0 {
		return nil, fmt.Errorf("unbalanced %s", name)
	}

	return gnStrings(source[location[1]:end]), nil
}

// gnStrings reads the string literals of GN code, skipping # comments.
func gnStrings(source string) []string {
	var out []string
	for _, line := range strings.Split(source, "\n") {
		if comment := strings.IndexByte(line, '#'); comment >= 0 {
			line = line[:comment]
		}
		for _, match := range gnString.FindAllStringSubmatch(line, -1) {
			out = append(out, match[1])
		}
	}

	return out
}

func extractFeatures(source string) ([]string, error) {
	var names []string
	statesByName := map[string][]string{}
	for offset := 0; ; {
		index := strings.Index(source[offset:], "BASE_FEATURE(")
		if index < 0 {
			break
		}
		open := offset + index + len("BASE_FEATURE")
		end := matching(source, open)
		if end < 0 {
			return nil, fmt.Errorf("unbalanced BASE_FEATURE at %d", open)
		}
		body := stripComments(source[open+1 : end])
		offset = end
		name := featureName.FindString(body)
		if name == "" {
			continue
		}
		var states []string
		for _, match := range featureState.FindAllStringSubmatch(body, -1) {
			states = append(states, match[1])
		}
		if len(states) == 0 {
			parts := strings.Split(body, ",")
			states = []string{strings.Join(strings.Fields(parts[len(parts)-1]), " ")}
		}
		if _, seen := statesByName[name]; !seen {
			names = append(names, name)
		}
		for _, state := range states {
			if !slices.Contains(statesByName[name], state) {
				statesByName[name] = append(statesByName[name], state)
			}
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no BASE_FEATURE")
	}
	out := make([]string, 0, len(names))
	for _, name := range names {
		out = append(out, name+"="+strings.Join(statesByName[name], "|"))
	}
	slices.Sort(out)

	return out, nil
}

// extractFeatureParams lists the default of every feature param, as
// name=default, in all three declaration forms: BASE_FEATURE_PARAM with or
// without a name string, BASE_FEATURE_ENUM_PARAM, and FeatureParam<T> k{...}.
func extractFeatureParams(source string) ([]string, error) {
	var out []string
	text := stripComments(source)
	for _, location := range paramDeclaration.FindAllStringSubmatchIndex(text, -1) {
		open := location[1] - 1
		end := matching(text, open)
		if end < 0 {
			return nil, fmt.Errorf("unbalanced feature param at %d", open)
		}
		fields := topLevelFields(text[open+1 : end])
		var name, value string
		switch {
		case location[2] >= 0 && len(fields) >= 3:
			name, value = text[location[2]:location[3]], fields[2]
		case strings.HasPrefix(text[location[0]:], "BASE_FEATURE_ENUM_PARAM") && len(fields) >= 5:
			name, value = fields[1], fields[len(fields)-2]
		case len(fields) >= 4:
			name, value = fields[1], fields[len(fields)-1]
		default:
			continue
		}
		out = append(out, strings.TrimSpace(name)+"="+strings.Join(strings.Fields(value), " "))
	}
	slices.Sort(out)

	return out, nil
}

// extractBlinkRuntimeFeatures lists the base::Feature blink generates for each
// runtime_enabled_features.json5 entry: enabled when its status is stable,
// unless base_feature_status says otherwise, and none when base_feature is
// "none". A status that differs per platform gives every state it can take.
func extractBlinkRuntimeFeatures(source string) ([]string, error) {
	start := strings.Index(source, "data: [")
	if start < 0 {
		return nil, fmt.Errorf("no data array")
	}
	text := stripComments(source[start+len("data: "):])
	end := matching(text, 0)
	if end < 0 {
		return nil, fmt.Errorf("unbalanced data array")
	}
	var out []string
	for index := 1; index < end; index++ {
		if isLiteralStart(text, index) {
			index = literalEnd(text, index)
			continue
		}
		if text[index] != '{' {
			continue
		}
		closing := matching(text, index)
		if closing < 0 {
			return nil, fmt.Errorf("unbalanced entry at %d", index)
		}
		entry := text[index+1 : closing]
		index = closing
		nameMatch := runtimeName.FindStringSubmatch(entry)
		if nameMatch == nil {
			continue
		}
		feature := nameMatch[1]
		if base := runtimeBaseFeature.FindStringSubmatch(entry); base != nil {
			if base[1] == "none" {
				continue
			}
			feature = base[1]
		}
		var states []string
		state := func(status string) string {
			if status == "stable" {
				return "ENABLED"
			}
			return "DISABLED"
		}
		switch base := runtimeBaseStatus.FindStringSubmatch(entry); {
		case base != nil && base[1] == "enabled":
			states = []string{"ENABLED"}
		case base != nil && base[1] == "disabled":
			states = []string{"DISABLED"}
		case runtimeStatusByOS.MatchString(entry):
			for _, value := range runtimeStatusOSValue.FindAllStringSubmatch(runtimeStatusByOS.FindStringSubmatch(entry)[1], -1) {
				if current := state(value[1]); !slices.Contains(states, current) {
					states = append(states, current)
				}
			}
		default:
			status := ""
			if match := runtimeStatusString.FindStringSubmatch(entry); match != nil {
				status = match[1]
			}
			states = []string{state(status)}
		}
		out = append(out, "k"+feature+"="+strings.Join(states, "|"))
	}
	slices.Sort(out)

	return out, nil
}

// FeatureReads lists the features and feature params a C++ file reads.
func FeatureReads(source string) (features, params []string) {
	text := stripComments(source)
	for _, match := range featureRead.FindAllStringSubmatch(text, -1) {
		if !slices.Contains(features, match[1]) {
			features = append(features, match[1])
		}
	}
	for _, match := range paramRead.FindAllStringSubmatch(text, -1) {
		if !slices.Contains(params, match[1]) {
			params = append(params, match[1])
		}
	}
	slices.Sort(features)
	slices.Sort(params)

	return features, params
}

func extractQuicheFlags(source string) ([]string, error) {
	var out []string
	for _, match := range quicheFlag.FindAllStringSubmatch(source, -1) {
		out = append(out, match[1]+" internal="+match[2]+" external="+match[3])
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no QUICHE_FLAG")
	}
	slices.Sort(out)

	return out, nil
}

func extractGNArg(source, name string) ([]string, error) {
	pattern := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(name) + `\s*=\s*(.+?)\s*$`)
	match := pattern.FindStringSubmatch(source)
	if match == nil {
		return nil, fmt.Errorf("no gn arg %s", name)
	}

	return []string{match[1]}, nil
}

// TrustAnchors applies Chrome's selection: every trust_anchors entry with an
// ID, and additional_certs entries only when they set tls_trust_anchor.
func TrustAnchors(textproto string) ([]TrustAnchor, error) {
	var anchors []TrustAnchor
	for _, location := range anchorBlock.FindAllStringSubmatchIndex(textproto, -1) {
		end := matching(textproto, location[1]-1)
		if end < 0 {
			return nil, fmt.Errorf("unbalanced %s block at %d", textproto[location[2]:location[3]], location[0])
		}
		body := textproto[location[1]:end]
		match := trustAnchorID.FindStringSubmatch(body)
		if match == nil || textproto[location[2]:location[3]] == "additional_certs" && !tlsAnchorFlag.MatchString(body) {
			continue
		}
		var id []byte
		for _, hexByte := range escapedByte.FindAllStringSubmatch(match[1], -1) {
			value, _ := strconv.ParseUint(hexByte[1], 16, 8)
			id = append(id, byte(value))
		}
		sha := regexp.MustCompile(`sha256_hex:\s*"([0-9a-f]{64})"`).FindStringSubmatch(body)
		if sha == nil {
			return nil, fmt.Errorf("trust anchor %s has no sha256_hex", RelativeOID(id))
		}
		anchors = append(anchors, TrustAnchor{ID: id, SHA256: sha[1]})
	}
	slices.SortFunc(anchors, func(a, b TrustAnchor) int { return bytes.Compare(a.ID, b.ID) })

	return anchors, nil
}

func extractTrustAnchorIDs(source string) ([]string, error) {
	anchors, err := TrustAnchors(source)
	if err != nil {
		return nil, err
	}
	var ids [][]byte
	for _, anchor := range anchors {
		ids = append(ids, anchor.ID)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("no trust_anchor_id")
	}
	slices.SortFunc(ids, bytes.Compare)
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, RelativeOID(id))
	}

	return out, nil
}

func RelativeOID(encoded []byte) string {
	var arcs []string
	var value uint64
	for _, current := range encoded {
		value = value<<7 | uint64(current&0x7f)
		if current&0x80 == 0 {
			arcs = append(arcs, strconv.FormatUint(value, 10))
			value = 0
		}
	}

	return strings.Join(arcs, ".")
}

func EncodeRelativeOID(dotted string) ([]byte, error) {
	var out []byte
	for _, arc := range strings.Split(dotted, ".") {
		value, err := strconv.ParseUint(arc, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("arc %q of %q: %w", arc, dotted, err)
		}
		chunk := []byte{byte(value & 0x7f)}
		for value >>= 7; value > 0; value >>= 7 {
			chunk = append([]byte{byte(value&0x7f) | 0x80}, chunk...)
		}
		out = append(out, chunk...)
	}

	return out, nil
}

func extractCalls(source string) ([]string, error) {
	var out []string
	for _, match := range sslCall.FindAllStringSubmatch(stripComments(source), -1) {
		if !slices.Contains(out, match[1]) {
			out = append(out, match[1])
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no SSL_ configuration calls")
	}
	slices.Sort(out)

	return out, nil
}

func extractLines(source, pattern string) ([]string, error) {
	matcher := regexp.MustCompile(pattern)
	var out []string
	for _, line := range strings.Split(source, "\n") {
		if matcher.MatchString(line) {
			out = append(out, strings.TrimSpace(line))
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no line matches %s", pattern)
	}

	return out, nil
}

// extractCapture joins the groups of a pattern with more than one with a tab.
func extractCapture(source, pattern string) ([]string, error) {
	var out []string
	for _, match := range regexp.MustCompile(pattern).FindAllStringSubmatch(source, -1) {
		if value := strings.Join(match[1:], "\t"); !slices.Contains(out, value) {
			out = append(out, value)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no match for %s", pattern)
	}
	slices.Sort(out)

	return out, nil
}

func Region(source, pattern string) (string, error) {
	location := regexp.MustCompile(pattern).FindStringIndex(source)
	if location == nil {
		return "", fmt.Errorf("no match for %s", pattern)
	}
	start := strings.LastIndexByte(source[:location[0]], '\n') + 1
	open := strings.IndexByte(source[location[0]:], '{')
	if open < 0 {
		return "", fmt.Errorf("no body after %s", pattern)
	}
	end := matching(source, location[0]+open)
	if end < 0 {
		return "", fmt.Errorf("unbalanced body after %s", pattern)
	}
	if rest := strings.TrimLeft(source[end+1:], " \t"); strings.HasPrefix(rest, ";") {
		end += len(source[end+1:]) - len(rest) + 1
	}

	return source[start : end+1], nil
}

func initializer(source, name string) (string, error) {
	pattern := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\s*\[\]\s*=\s*\{`)
	location := pattern.FindStringIndex(source)
	if location == nil {
		return "", fmt.Errorf("no %s", name)
	}
	end := matching(source, location[1]-1)
	if end < 0 {
		return "", fmt.Errorf("unbalanced %s", name)
	}

	return source[location[1]:end], nil
}

func matching(source string, open int) int {
	closer := map[byte]byte{'{': '}', '(': ')', '[': ']'}[source[open]]
	if closer == 0 {
		return -1
	}
	depth := 0
	for index := open; index < len(source); index++ {
		if isLiteralStart(source, index) {
			index = literalEnd(source, index)
			continue
		}
		switch current := source[index]; current {
		case '/':
			if index+1 < len(source) && source[index+1] == '/' {
				index = skipTo(source, index, "\n")
			} else if index+1 < len(source) && source[index+1] == '*' {
				index = skipTo(source, index+2, "*/") + 1
			}
		case source[open]:
			depth++
		case closer:
			depth--
			if depth == 0 {
				return index
			}
		}
	}

	return -1
}

func statementEnd(source string, from int) int {
	for index := from; index < len(source); index++ {
		if isLiteralStart(source, index) {
			index = literalEnd(source, index)
			continue
		}
		switch source[index] {
		case ';':
			return index
		}
	}

	return len(source)
}

func skipQuoted(source string, index int) int {
	quote := source[index]
	for index++; index < len(source); index++ {
		switch source[index] {
		case '\\':
			index++
		case quote:
			return index
		}
	}

	return len(source) - 1
}

func skipTo(source string, from int, marker string) int {
	index := strings.Index(source[from:], marker)
	if index < 0 {
		return len(source) - 1
	}

	return from + index
}

// stripComments drops // and /* */ comments outside string, raw string and
// character literals.
func stripComments(source string) string {
	var out strings.Builder
	for index := 0; index < len(source); index++ {
		switch {
		case isLiteralStart(source, index):
			end := literalEnd(source, index)
			out.WriteString(source[index : end+1])
			index = end
		case strings.HasPrefix(source[index:], "//"):
			newline := strings.IndexByte(source[index:], '\n')
			if newline < 0 {
				return out.String()
			}
			index += newline - 1
		case strings.HasPrefix(source[index:], "/*"):
			closing := strings.Index(source[index+2:], "*/")
			if closing < 0 {
				return out.String()
			}
			out.WriteByte(' ')
			index += 2 + closing + 1
		default:
			out.WriteByte(source[index])
		}
	}

	return out.String()
}

// stringLiterals returns the decoded string and raw string literals in source,
// outside comments.
func stringLiterals(source string) []string {
	var out []string
	text := stripComments(source)
	for index := 0; index < len(text); index++ {
		if !isLiteralStart(text, index) {
			continue
		}
		end := literalEnd(text, index)
		if text[index] == '"' {
			out = append(out, literalValue(text, index, end))
		}
		index = end
	}

	return out
}

func literalValue(source string, start, end int) string {
	if start > 0 && source[start-1] == 'R' {
		open := strings.IndexByte(source[start:], '(')
		delimiter := source[start+1 : start+open]
		return source[start+open+1 : end-len(delimiter)-1]
	}

	return unescape(source[start+1 : end])
}

// topLevelFields splits an aggregate's fields on commas outside nested braces,
// parentheses, brackets and literals.
func topLevelFields(source string) []string {
	var fields []string
	start := 0
	for index := 0; index < len(source); index++ {
		switch current := source[index]; {
		case isLiteralStart(source, index):
			index = literalEnd(source, index)
		case current == '{' || current == '(' || current == '[':
			if end := matching(source, index); end > 0 {
				index = end
			}
		case current == ',':
			fields = append(fields, source[start:index])
			start = index + 1
		}
	}

	return append(fields, source[start:])
}

// isLiteralStart reports a string, raw string or character literal at index. A
// quote after a digit or a letter is a C++14 digit separator or part of a
// prefix like u8, not the start of a character literal.
func isLiteralStart(source string, index int) bool {
	switch source[index] {
	case '"':
		return true
	case '\'':
		return index == 0 || !isIdentifierByte(source[index-1])
	}

	return false
}

func isIdentifierByte(value byte) bool {
	return value == '_' || value >= '0' && value <= '9' || value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z'
}

// literalEnd returns the index of the closing quote of the literal at index,
// including a raw string R"delim(...)delim".
func literalEnd(source string, index int) int {
	if source[index] == '"' && index > 0 && source[index-1] == 'R' {
		open := strings.IndexByte(source[index:], '(')
		if open > 0 {
			terminator := ")" + source[index+1:index+open] + "\""
			if closing := strings.Index(source[index+open:], terminator); closing >= 0 {
				return index + open + closing + len(terminator) - 1
			}
		}
	}

	return skipQuoted(source, index)
}

func unescape(literal string) string {
	if value, err := strconv.Unquote(`"` + literal + `"`); err == nil {
		return value
	}

	return literal
}
