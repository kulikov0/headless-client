package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"text/tabwriter"

	"github.com/kulikov0/headless-client/internal/wire"
)

func compressionRow(t *testing.T, left, right [][]uint8) string {
	t.Helper()
	groups := [2]*group{{}, {}}
	for index, methods := range [2][][]uint8{left, right} {
		for _, method := range methods {
			groups[index].hellos = append(groups[index].hellos, &wire.Hello{CompressionMethods: method})
		}
	}
	var out bytes.Buffer
	writer := tabwriter.NewWriter(&out, 0, 0, 1, ' ', 0)
	diff(writer, groups[0], groups[1])
	writer.Flush()
	lines := strings.Split(out.String(), "\n")
	for index, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "compression ") {
			return strings.Join(strings.Fields(line+" "+lines[index+1]), " ")
		}
	}
	t.Fatalf("no compression row in\n%s", out.String())

	return ""
}

func TestDiffComparesEveryHelloOfARole(t *testing.T) {
	for _, test := range []struct {
		name        string
		left, right [][]uint8
		want        string
	}{
		{"the same values in another order", [][]uint8{{0}, {1}}, [][]uint8{{1}, {0}}, "compression SAME 00 | 01"},
		{"a value in a later left hello", [][]uint8{{0}, {1}}, [][]uint8{{0}, {0}}, "compression DIFF only here: 01 only here:"},
		{"a value in a later right hello", [][]uint8{{0}, {0}}, [][]uint8{{0}, {1}}, "compression DIFF only here: only here: 01"},
	} {
		if got := compressionRow(t, test.left, test.right); !strings.HasPrefix(got, test.want) {
			t.Fatalf("%s: the report reads %q, want %q", test.name, got, test.want)
		}
	}
}

func TestFingerprintNeedsTheBuildOfEveryCapture(t *testing.T) {
	for _, test := range []struct {
		name      string
		manifests []string
		want      string
	}{
		{"no manifest", []string{"", ""}, "no such file"},
		{"a manifest that names no build", []string{`{"browser": " "}`, `{"browser": " "}`}, "names no browser build"},
		{"a manifest that does not parse", []string{`{`, `{`}, "unexpected end"},
		{"two builds", []string{`{"browser": "Google Chrome 1.0"}`, `{"browser": "Google Chrome 2.0"}`}, "the other captures"},
	} {
		var roles []*roleCapture
		for index, manifest := range test.manifests {
			directory := filepath.Join(t.TempDir(), string(rune('a'+index)))
			if err := os.Mkdir(directory, 0o755); err != nil {
				t.Fatal(err)
			}
			if manifest != "" {
				if err := os.WriteFile(filepath.Join(directory, "manifest.json"), []byte(manifest), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			roles = append(roles, &roleCapture{name: "browser", path: filepath.Join(directory, "browser.pcap")})
		}
		err := writeFingerprint(filepath.Join(t.TempDir(), "fixture.json"), roles, "")
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("%s: writeFingerprint returned %v, want an error with %q", test.name, err, test.want)
		}
	}
}
