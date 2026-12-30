package chromesource

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

type Snapshot struct {
	Version   string              `json:"version"`
	Revisions map[Repo]string     `json:"revisions"`
	Values    map[string][]string `json:"values"`
	Watch     map[string]string   `json:"watch"`
	Missing   map[string]string   `json:"missing,omitempty"`
}

func Build(source *Source, anchors []Anchor) (*Snapshot, error) {
	snapshot := &Snapshot{
		Version:   source.Version,
		Revisions: source.Revisions,
		Values:    map[string][]string{},
		Watch:     map[string]string{},
		Missing:   map[string]string{},
	}
	table := defines{}
	read := map[string][]string{}
	ordered := slices.Clone(anchors)
	slices.SortStableFunc(ordered, func(a, b Anchor) int {
		return boolRank(a.Kind != KindDefines) - boolRank(b.Kind != KindDefines)
	})
	for _, anchor := range ordered {
		text, err := source.Read(anchor.Repo, anchor.Path)
		if err != nil {
			if errors.Is(err, errNotFound) || errors.Is(err, os.ErrNotExist) {
				snapshot.Missing[anchor.Name] = "file " + anchor.Path + " absent"
				continue
			}
			return nil, err
		}
		if scope, ok := gateScope(anchor, string(text)); ok {
			read[anchor.Path] = append(read[anchor.Path], scope)
		}
		values, err := extract(anchor, text, table)
		if err != nil {
			snapshot.Missing[anchor.Name] = err.Error()
			continue
		}
		if anchor.Kind.watched() {
			snapshot.Watch[anchor.Name] = values[0]
			if scope, ok := configScope(anchor, string(text)); ok {
				sets, handoffs := ConfigSets(scope)
				if len(sets) > 0 {
					snapshot.Values[ConfigSetPrefix+anchor.Name] = sets
				}
				if len(handoffs) > 0 {
					snapshot.Values[ConfigHandoffPrefix+anchor.Name] = handoffs
				}
			}
			continue
		}
		snapshot.Values[anchor.Name] = values
	}
	for path, scopes := range read {
		features, params := FeatureReads(strings.Join(scopes, "\n"))
		if len(features) > 0 {
			snapshot.Values[FeatureReadPrefix+path] = features
		}
		if len(params) > 0 {
			snapshot.Values[ParamReadPrefix+path] = params
		}
	}
	if len(snapshot.Missing) == 0 {
		snapshot.Missing = nil
	}

	return snapshot, nil
}

// gateScope is the code an anchor covers, in which a feature or param read gates
// the anchored value: a region's body, otherwise the whole C++ file. Files that
// only declare features or values are not scanned.
func gateScope(anchor Anchor, text string) (string, bool) {
	if anchor.Repo != Chromium || !strings.HasSuffix(anchor.Path, ".cc") && !strings.HasSuffix(anchor.Path, ".h") {
		return "", false
	}
	switch anchor.Kind {
	case KindVersion, KindDefines, KindFeatures, KindFeatureParams, KindQuicheFlags, KindGNArg, KindTrustAnchorIDs, KindTrustAnchorCerts:
		return "", false
	case KindRegion:
		region, err := Region(text, anchor.Symbol)
		return region, err == nil
	}

	return text, true
}

// Only hashed code, so a change there shows in the diff.
func configScope(anchor Anchor, text string) (string, bool) {
	if !anchor.Kind.watched() || !strings.HasSuffix(anchor.Path, ".cc") && !strings.HasSuffix(anchor.Path, ".h") {
		return "", false
	}
	if anchor.Kind == KindFile {
		return text, true
	}
	region, err := Region(text, anchor.Symbol)

	return region, err == nil
}

// The features and feature params read in the code the manifest covers are
// stored under these prefixes, keyed by file, so a new gate shows without a
// hand-kept list.
const (
	FeatureReadPrefix = "features.read "
	ParamReadPrefix   = "params.read "
)

func boolRank(value bool) int {
	if value {
		return 1
	}
	return 0
}

func (s *Snapshot) Write(path string) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}

	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func Load(path string) (*Snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var snapshot Snapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	return &snapshot, nil
}

func (s *Snapshot) Value(name string) []string {
	return s.Values[name]
}

func (s *Snapshot) Feature(list, name string) string {
	for _, entry := range s.Values[list] {
		if feature, state, ok := strings.Cut(entry, "="); ok && feature == name {
			return state
		}
	}

	return ""
}

func Diff(writer io.Writer, older, newer *Snapshot, olderSource, newerSource *Source, anchors []Anchor) int {
	changes := 0
	fmt.Fprintf(writer, "%s -> %s\n", older.Version, newer.Version)
	for _, repo := range []Repo{BoringSSL, Quiche, WebRTC} {
		if older.Revisions[repo] != newer.Revisions[repo] {
			fmt.Fprintf(writer, "  %s %s -> %s\n", repo, short(older.Revisions[repo]), short(newer.Revisions[repo]))
		}
	}
	for _, anchor := range anchors {
		if older.Missing[anchor.Name] != newer.Missing[anchor.Name] {
			changes++
			fmt.Fprintf(writer, "\n~ %s missing: %q -> %q\n", anchor.Name, older.Missing[anchor.Name], newer.Missing[anchor.Name])
			continue
		}
		if anchor.Kind.watched() {
			if older.Watch[anchor.Name] == newer.Watch[anchor.Name] {
				continue
			}
			changes++
			fmt.Fprintf(writer, "\n~ %s  %s %s\n", anchor.Name, anchor.Repo, anchor.Path)
			writeRegionDiff(writer, anchor, olderSource, newerSource)
			continue
		}
		before, after := older.Values[anchor.Name], newer.Values[anchor.Name]
		if slices.Equal(before, after) {
			continue
		}
		changes++
		fmt.Fprintf(writer, "\n~ %s  %s %s\n", anchor.Name, anchor.Repo, anchor.Path)
		writeValueDiff(writer, before, after)
	}
	derived := map[string]bool{}
	for _, snapshot := range []*Snapshot{older, newer} {
		for name := range snapshot.Values {
			for _, prefix := range []string{FeatureReadPrefix, ParamReadPrefix, ConfigSetPrefix, ConfigHandoffPrefix} {
				if strings.HasPrefix(name, prefix) {
					derived[name] = true
				}
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(derived)) {
		before, after := older.Values[name], newer.Values[name]
		if slices.Equal(before, after) {
			continue
		}
		changes++
		fmt.Fprintf(writer, "\n~ %s\n", name)
		writeValueDiff(writer, before, after)
	}
	if changes == 0 {
		fmt.Fprintln(writer, "no anchored change")
	}

	return changes
}

func short(revision string) string {
	if len(revision) > 12 {
		return revision[:12]
	}
	return revision
}

func keyed(values []string) (map[string]string, bool) {
	out := map[string]string{}
	for _, value := range values {
		index := strings.IndexAny(value, "= ")
		if index <= 0 || !strings.Contains(value, "=") {
			return nil, false
		}
		if _, duplicate := out[value[:index]]; duplicate {
			return nil, false
		}
		out[value[:index]] = value[index+1:]
	}

	return out, true
}

func writeKeyedDiff(writer io.Writer, before, after map[string]string) {
	var removed []string
	for _, key := range slices.Sorted(maps.Keys(before)) {
		if _, kept := after[key]; !kept {
			removed = append(removed, key)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(after)) {
		previous, existed := before[key]
		switch {
		case !existed:
			fmt.Fprintf(writer, "  + %s=%s\n", key, after[key])
		case previous != after[key]:
			fmt.Fprintf(writer, "  ~ %s: %s -> %s\n", key, previous, after[key])
		}
	}
	if len(removed) > 0 {
		fmt.Fprintf(writer, "  - removed %d: %s\n", len(removed), strings.Join(removed, " "))
	}
}

func writeValueDiff(writer io.Writer, before, after []string) {
	if beforeKeys, ok := keyed(before); ok {
		if afterKeys, ok := keyed(after); ok {
			writeKeyedDiff(writer, beforeKeys, afterKeys)
			return
		}
	}
	removed, added := 0, 0
	for _, value := range before {
		if !slices.Contains(after, value) {
			removed++
			fmt.Fprintf(writer, "  - %s\n", value)
		}
	}
	for _, value := range after {
		if !slices.Contains(before, value) {
			added++
			fmt.Fprintf(writer, "  + %s\n", value)
		}
	}
	if removed == 0 && added == 0 {
		fmt.Fprintf(writer, "  order  %s\n      -> %s\n", strings.Join(before, ", "), strings.Join(after, ", "))
	}
}

func writeRegionDiff(writer io.Writer, anchor Anchor, olderSource, newerSource *Source) {
	before, beforeErr := anchorText(anchor, olderSource)
	after, afterErr := anchorText(anchor, newerSource)
	if beforeErr != nil || afterErr != nil {
		fmt.Fprintf(writer, "  text unavailable: %v %v\n", beforeErr, afterErr)
		return
	}
	directory, err := os.MkdirTemp("", "chromesource")
	if err != nil {
		fmt.Fprintf(writer, "  %v\n", err)
		return
	}
	defer os.RemoveAll(directory)
	beforePath := filepath.Join(directory, olderSource.Version)
	afterPath := filepath.Join(directory, newerSource.Version)
	os.WriteFile(beforePath, []byte(before), 0o644)
	os.WriteFile(afterPath, []byte(after), 0o644)
	output, _ := exec.Command("diff", "-u", "--label", olderSource.Version, "--label", newerSource.Version, beforePath, afterPath).Output()
	for _, line := range strings.Split(strings.TrimRight(string(output), "\n"), "\n") {
		fmt.Fprintf(writer, "  %s\n", line)
	}
}

func anchorText(anchor Anchor, source *Source) (string, error) {
	text, err := source.Read(anchor.Repo, anchor.Path)
	if err != nil {
		return "", err
	}
	if anchor.Kind == KindFile {
		return string(text), nil
	}

	return Region(string(text), anchor.Symbol)
}
