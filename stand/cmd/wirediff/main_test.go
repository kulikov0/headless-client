package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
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

// fingerprintHello is a client hello with the given extensions and, from
// greaseAt 0 or 1, a version_information with the GREASE version at that index.
func fingerprintHello(extensions []uint16, greaseAt int) *wire.Hello {
	hello := &wire.Hello{Kind: wire.HelloTLSClient}
	for _, extension := range extensions {
		hello.Extensions = append(hello.Extensions, wire.Extension{Type: extension})
	}
	if greaseAt >= 0 {
		others := slices.Insert([]string{"00000001"}, greaseAt, "1a2a3a4a")
		hello.QUICTransportParams = []wire.QUICTransportParam{{ID: 0x11, Value: "00000001" + strings.Join(others, "")}}
	}

	return hello
}

func TestFingerprintFilesTheWebTransportHost(t *testing.T) {
	tcp := []observation{
		{fingerprintHello([]uint16{0x0010}, -1), "www.example.com", transportTLS},
		{fingerprintHello([]uint16{0x0010, 0x0029}, -1), "www.example.com", transportTLS},
	}
	http3 := func(target string, greaseAt int) observation {
		return observation{fingerprintHello([]uint16{0x0010, 0xfe0d}, greaseAt), target, transportQUIC}
	}
	webTransport := func(greaseAt int) observation {
		return observation{fingerprintHello([]uint16{0x0010}, greaseAt), "wt.example.com", transportQUIC}
	}
	both := append(slices.Clone(tcp), http3("www.example.com", 0), http3("www.example.com", 1), http3("wt.example.com.cdn", 1),
		webTransport(0), webTransport(1))
	for _, test := range []struct {
		name         string
		webTransport string
		observations []observation
		want         string
	}{
		{"the host and a longer one", "wt.example.com", both, ""},
		{"no host", "", both, "no fresh webtransport hello"},
		{"one GREASE position", "wt.example.com", append(slices.Clone(both[:5]), webTransport(0)), "webtransport hellos show"},
	} {
		directory := t.TempDir()
		if err := os.WriteFile(filepath.Join(directory, "manifest.json"), []byte(`{"browser": "Google Chrome 1.0"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		role := &roleCapture{name: "browser", path: filepath.Join(directory, "browser.pcap"), observations: test.observations}
		path := filepath.Join(directory, "fixture.json")
		err := writeFingerprint(path, []*roleCapture{role}, "", test.webTransport)
		if test.want != "" {
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("%s: writeFingerprint returned %v, want an error with %q", test.name, err, test.want)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var fixture wire.CaptureFixture
		if err := json.Unmarshal(data, &fixture); err != nil {
			t.Fatal(err)
		}
		if len(fixture.WebTransport.Fresh) != 1 || slices.Contains(fixture.WebTransport.Fresh[0].Extensions, "fe0d") || len(fixture.QUIC.Fresh) != 1 {
			t.Fatalf("%s: webtransport holds %v and quic %v, want the wt.example.com hello apart", test.name, fixture.WebTransport.Fresh, fixture.QUIC.Fresh)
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
		err := writeFingerprint(filepath.Join(t.TempDir(), "fixture.json"), roles, "", "")
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("%s: writeFingerprint returned %v, want an error with %q", test.name, err, test.want)
		}
	}
}
