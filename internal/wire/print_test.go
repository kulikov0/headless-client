package wire

import (
	"encoding/binary"
	"encoding/hex"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// printMasked are Hello fields Print leaves out on purpose.
var printMasked = map[string]string{
	"Random":           "drawn per connection",
	"Raw":              "source of Bodies",
	"ServerName":       "compared as the target",
	"Kind":             "prints are grouped per kind",
	"MessageSeq":       "DTLS only",
	"CookieLen":        "DTLS only",
	"PointFormats":     "in Bodies as 000b",
	"UseSRTPProfiles":  "in Bodies as 000e",
	"PSKTicketAges":    "obfuscated, counted in 0029",
	"PSKBinderLengths": "follow the cipher suite, counted in 0029",
}

func chromeHello(t *testing.T) *Hello {
	t.Helper()
	data, err := os.ReadFile("testdata/tls_clienthello_chrome159.hex")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	hello, err := ParseHello(raw)
	if err != nil {
		t.Fatal(err)
	}

	return hello
}

func copyHello(hello *Hello) *Hello {
	copied := *hello
	copied.CipherSuites = append([]uint16(nil), hello.CipherSuites...)
	copied.Extensions = append([]Extension(nil), hello.Extensions...)
	copied.SupportedGroups = append([]uint16(nil), hello.SupportedGroups...)
	copied.SupportedVersions = append([]uint16(nil), hello.SupportedVersions...)
	copied.KeyShareGroups = append([]uint16(nil), hello.KeyShareGroups...)
	copied.KeyShareLengths = append([]int(nil), hello.KeyShareLengths...)
	copied.SignatureAlgorithms = append([]uint16(nil), hello.SignatureAlgorithms...)
	copied.ALPN = append([]string(nil), hello.ALPN...)
	copied.CompressionMethods = append([]uint8(nil), hello.CompressionMethods...)
	copied.QUICTransportParams = append([]QUICTransportParam(nil), hello.QUICTransportParams...)
	copied.PSKTicketAges = append([]uint32(nil), hello.PSKTicketAges...)
	copied.PSKBinderLengths = append([]int(nil), hello.PSKBinderLengths...)

	return &copied
}

func TestPrintMasksWhatChromeDrawsPerConnection(t *testing.T) {
	hello := chromeHello(t)
	other := copyHello(hello)
	other.Random = make([]byte, 32)
	other.ServerName = "other.example"
	for index, suite := range other.CipherSuites {
		if IsGREASE(suite) {
			other.CipherSuites[index] = 0xfafa
		}
	}
	other.QUICTransportParams = append(other.QUICTransportParams, QUICTransportParam{ID: 0x3127, Value: "717b"})
	hello.QUICTransportParams = append(hello.QUICTransportParams, QUICTransportParam{ID: 0x3127, Value: "80005279"})
	if !hello.Print().Equal(other.Print()) {
		t.Fatalf("hellos that differ only in GREASE, random, server name and initial_round_trip_time print apart:\n%s\n%s", hello.Print(), other.Print())
	}

	other.QUICTransportParams = append(other.QUICTransportParams, QUICTransportParam{ID: 0x01, Value: "80007530"})
	hello.QUICTransportParams = append(hello.QUICTransportParams, QUICTransportParam{ID: 0x01, Value: "4064"})
	if hello.Print().Equal(other.Print()) {
		t.Fatal("hellos with different max_idle_timeout print alike")
	}
}

func TestPrintShowsTheFixedECHFields(t *testing.T) {
	print := chromeHello(t).Print()
	if print.Bodies["fe0d"] != "type=0 kdf=0001 aead=0001 enc=32" || print.ECHPayloadLength == 0 {
		t.Fatalf("ECH body %q payload %d, Chrome's GREASE ECH is an outer HPKE X25519/HKDF-SHA256/AES-128-GCM extension", print.Bodies["fe0d"], print.ECHPayloadLength)
	}
	if !strings.Contains(strings.Join(print.KeyShares, " "), "GREASE=group") {
		t.Fatalf("key shares %q, BoringSSL draws the key share GREASE from the group GREASE", print.KeyShares)
	}
}

func TestEveryParsedFieldShowsInThePrint(t *testing.T) {
	hello := chromeHello(t)
	base := hello.Print().String()
	fields := reflect.TypeOf(*hello)
	for index := 0; index < fields.NumField(); index++ {
		name := fields.Field(index).Name
		if _, masked := printMasked[name]; masked {
			continue
		}
		mutated := copyHello(hello)
		value := reflect.ValueOf(mutated).Elem().Field(index)
		switch value.Kind() {
		case reflect.Int, reflect.Int64:
			value.SetInt(value.Int() + 1)
		case reflect.Uint8, reflect.Uint16, reflect.Uint32:
			value.SetUint(value.Uint() + 1)
		case reflect.String:
			value.SetString(value.String() + "x")
		case reflect.Slice:
			switch {
			case value.Len() == 0 && value.Type().Elem() == reflect.TypeOf(QUICTransportParam{}):
				value.Set(reflect.Append(value, reflect.ValueOf(QUICTransportParam{ID: 0x3f, Value: "01"})))
			case value.Len() == 0:
				t.Fatalf("field %s is empty in the Chrome hello; give the test a value for it", name)
			default:
				first := value.Index(0)
				switch first.Kind() {
				case reflect.Uint8, reflect.Uint16:
					first.SetUint(first.Uint() + 1)
				case reflect.Int:
					first.SetInt(first.Int() + 1)
				case reflect.String:
					first.SetString(first.String() + "x")
				case reflect.Struct:
					first.Field(0).SetUint(first.Field(0).Uint() + 1)
				default:
					t.Fatalf("field %s has elements of kind %s the test cannot change", name, first.Kind())
				}
			}
		default:
			t.Fatalf("field %s has kind %s the test cannot change", name, value.Kind())
		}
		if mutated.Print().String() == base {
			t.Fatalf("changing Hello.%s leaves the print unchanged; show it in Print or list it in printMasked with a reason", name)
		}
	}
}

func resumedHello(t *testing.T, ticket int, ages []uint32, binders []int) *Hello {
	t.Helper()
	hello := chromeHello(t)
	var identities, binderList []byte
	for _, age := range ages {
		identities = binary.BigEndian.AppendUint16(identities, uint16(ticket))
		identities = binary.BigEndian.AppendUint32(append(identities, make([]byte, ticket)...), age)
	}
	for _, length := range binders {
		binderList = append(append(binderList, byte(length)), make([]byte, length)...)
	}
	body := append(binary.BigEndian.AppendUint16(nil, uint16(len(identities))), identities...)
	body = append(binary.BigEndian.AppendUint16(body, uint16(len(binderList))), binderList...)
	extension := append(binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, extPreSharedKey), uint16(len(body))), body...)
	raw := append(slices.Clone(hello.Raw), extension...)
	grow := func(at, size int) {
		var value int
		for index := range size {
			value = value<<8 | int(raw[at+index])
		}
		value += len(extension)
		for index := size - 1; index >= 0; index-- {
			raw[at+index] = byte(value)
			value >>= 8
		}
	}
	grow(3, 2)
	grow(6, 3)
	grow(hello.Extensions[0].Offset-2, 2)
	resumed, err := ParseHello(raw)
	if err != nil {
		t.Fatal(err)
	}

	return resumed
}

func TestPrintShowsThePreSharedKeyCountsAlone(t *testing.T) {
	hello := resumedHello(t, 192, []uint32{0x12345678}, []int{48})
	if !slices.Equal(hello.PSKTicketAges, []uint32{0x12345678}) || !slices.Equal(hello.PSKBinderLengths, []int{48}) {
		t.Fatalf("parsed ages %v and binders %v, want [305419896] and [48]", hello.PSKTicketAges, hello.PSKBinderLengths)
	}
	print := hello.Print()
	if !print.Resumed() || print.Bodies["0029"] != "identities=1 binders=1" {
		t.Fatalf("resumed %v, pre_shared_key body %q", print.Resumed(), print.Bodies["0029"])
	}
	if other := resumedHello(t, 64, []uint32{7}, []int{32}).Print(); !print.Equal(other) {
		t.Fatalf("hellos that differ only in the ticket, its age and the binder length print apart:\n%s\n%s", print, other)
	}
	if other := resumedHello(t, 192, []uint32{1, 2}, []int{48, 48}).Print(); print.Equal(other) {
		t.Fatal("a hello with two identities prints like one with one")
	}
}
