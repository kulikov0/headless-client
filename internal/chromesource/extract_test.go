package chromesource

import (
	"bytes"
	"slices"
	"testing"
)

func mustExtract(t *testing.T, anchor Anchor, source string, table defines) []string {
	t.Helper()
	values, err := extract(anchor, []byte(source), table)
	if err != nil {
		t.Fatalf("%s: %v", anchor.Name, err)
	}

	return values
}

func TestCStringJoinsTheConcatenatedLiterals(t *testing.T) {
	source := `inline constexpr char kValue[] =
    "text/html,application/xml;q=0.9,image/avif,"
    "image/webp,*/*;q=0.8";
inline constexpr char kOther[] = "x";`
	got := mustExtract(t, Anchor{Kind: KindCString, Symbol: "kValue"}, source, defines{})
	if !slices.Equal(got, []string{"text/html,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"}) {
		t.Fatalf("got %q", got)
	}
}

func TestIdentListResolvesDefinesAndSkipsComments(t *testing.T) {
	table := defines{}
	extractDefines("#define SSL_SIGN_ML_DSA_44 0x0904\n#define SSL_SIGN_RSA_PKCS1_SHA256 0x0401\n", "SSL_SIGN_", table)
	source := `static const uint16_t kVerifyPrefs[] = {
      SSL_SIGN_ML_DSA_44,  // SSL_SIGN_ECDSA_SECP256R1_SHA256,
      /* SSL_SIGN_RSA_PSS_RSAE_SHA256, */ SSL_SIGN_RSA_PKCS1_SHA256,
  };`
	got := mustExtract(t, Anchor{Kind: KindIdentList, Symbol: "kVerifyPrefs", Tokens: `SSL_SIGN_\w+`}, source, table)
	want := []string{"0x0904 SSL_SIGN_ML_DSA_44", "0x0401 SSL_SIGN_RSA_PKCS1_SHA256"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestStructListKeepsDesignatedFields(t *testing.T) {
	table := defines{"SSL_GROUP_X25519": 0x1d, "SSL_GROUP_SECP256R1": 0x17}
	source := `const SSLNamedGroupInfo kGroups[] = {
    {.group_id = SSL_GROUP_X25519, .send_key_share = true},
    {.group_id = SSL_GROUP_SECP256R1, .send_key_share = false},
};`
	got := mustExtract(t, Anchor{Kind: KindStructList, Symbol: "kGroups"}, source, table)
	want := []string{
		"group_id=0x001d SSL_GROUP_X25519 send_key_share=true",
		"group_id=0x0017 SSL_GROUP_SECP256R1 send_key_share=false",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestStringListReadsAVectorInitializer(t *testing.T) {
	source := `const std::vector<std::string> greasey_chars = {" ", "(", ":", "/",
                                                  ")", ";"};`
	got := mustExtract(t, Anchor{Kind: KindStringList, Symbol: "greasey_chars"}, source, defines{})
	if !slices.Equal(got, []string{" ", "(", ":", "/", ")", ";"}) {
		t.Fatalf("got %q", got)
	}
}

func TestFeaturesMergePlatformBranches(t *testing.T) {
	source := `BASE_FEATURE(kPlain, base::FEATURE_ENABLED_BY_DEFAULT);
BASE_FEATURE(kNamed, "Named", base::FEATURE_DISABLED_BY_DEFAULT);
BASE_FEATURE(kSplit,
#if BUILDFLAG(IS_ANDROID)
             base::FEATURE_DISABLED_BY_DEFAULT
#else
             base::FEATURE_ENABLED_BY_DEFAULT
#endif
);
#if BUILDFLAG(IS_MAC)
BASE_FEATURE(kTwice, base::FEATURE_ENABLED_BY_DEFAULT);
#else
BASE_FEATURE(kTwice, base::FEATURE_DISABLED_BY_DEFAULT);
#endif
BASE_FEATURE_PARAM(int, kParam, &kPlain, "param", 0);`
	got := mustExtract(t, Anchor{Kind: KindFeatures}, source, defines{})
	want := []string{"kNamed=DISABLED", "kPlain=ENABLED", "kSplit=DISABLED|ENABLED", "kTwice=ENABLED|DISABLED"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestTrustAnchorIDsFollowChromesSelection(t *testing.T) {
	source := `trust_anchors {
  sha256_hex: "0000000000000000000000000000000000000000000000000000000000000001"
  trust_anchor_id: "\xd6\x79\x09\x01"  # 11129.9.1
}
trust_anchors {
  sha256_hex: "0000000000000000000000000000000000000000000000000000000000000002"
  constraints: { min_version: "153.0.8010.0" }
}
additional_certs {
  sha256_hex: "0000000000000000000000000000000000000000000000000000000000000003"
  trust_anchor_id: "\x83\x9a\x64\x8c\x9b\x2d\x01\x0a"  # 52580.200109.1.10
  tls_trust_anchor: true
}
additional_certs {
  sha256_hex: "0000000000000000000000000000000000000000000000000000000000000004"
  trust_anchor_id: "\x82\xdf\x13\x02\x01"  # 44947.2.1
}
trust_anchors {
  sha256_hex: "0000000000000000000000000000000000000000000000000000000000000005"
  trust_anchor_id: "\x82\xdf\x13\x02\x06"  # 44947.2.6
}`
	got := mustExtract(t, Anchor{Kind: KindTrustAnchorIDs}, source, defines{})
	want := []string{"44947.2.6", "52580.200109.1.10", "11129.9.1"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q: sorted by encoding, additional_certs only with tls_trust_anchor", got, want)
	}
}

func TestRelativeOIDRoundTripsTheRootStoreBytes(t *testing.T) {
	encoded, err := EncodeRelativeOID("52580.200109.1.10")
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a}
	if !bytes.Equal(encoded, want) {
		t.Fatalf("encoded %x, root_store.textproto carries %x", encoded, want)
	}
	if got := RelativeOID(want); got != "52580.200109.1.10" {
		t.Fatalf("decoded %s", got)
	}
}

func TestRegionSkipsBracesInStringsAndComments(t *testing.T) {
	source := `int other() { return 0; }
static bool target(int x) {
  // a stray } in a comment
  const char* s = "{ not a brace";
  if (x) {
    return true;
  }
  return false;
}
int after() { return 1; }`
	region, err := Region(source, `static bool target\(`)
	if err != nil {
		t.Fatal(err)
	}
	if region[len(region)-1] != '}' || bytes.Contains([]byte(region), []byte("after")) || !bytes.Contains([]byte(region), []byte("return false")) {
		t.Fatalf("region %q", region)
	}
}

func TestQuicheFlagsKeepBothDefaults(t *testing.T) {
	source := `QUICHE_FLAG(bool, quiche_reloadable_flag_b, false, true, "doc")
QUICHE_FLAG(bool, quiche_reloadable_flag_a, true, true, "doc, with comma")`
	got := mustExtract(t, Anchor{Kind: KindQuicheFlags}, source, defines{})
	want := []string{"quiche_reloadable_flag_a internal=true external=true", "quiche_reloadable_flag_b internal=false external=true"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestCallsListTheConfigurationAPI(t *testing.T) {
	source := `SSL_CTX_set_grease_enabled(ctx, 1);
  // SSL_set_ignored(ssl, 1);
  if (!SSL_set1_group_ids(ssl, ids, n)) {}
  SSL_set_permute_extensions(ssl, 1);
  SSL_get_cipher_by_value(id);`
	got := mustExtract(t, Anchor{Kind: KindCalls}, source, defines{})
	want := []string{"SSL_CTX_set_grease_enabled", "SSL_set1_group_ids", "SSL_set_permute_extensions"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestCaptureListsEachMatchOnce(t *testing.T) {
	source := `if (ssl_config_.trust_anchor_ids) {}
  SSL_set_early_data_enabled(ssl, ssl_config_.early_data_enabled);
  use(*ssl_config_.trust_anchor_ids);`
	got := mustExtract(t, Anchor{Kind: KindCapture, Symbol: `ssl_config_\.(\w+)`}, source, defines{})
	if want := []string{"early_data_enabled", "trust_anchor_ids"}; !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestCaptureJoinsSeveralGroups(t *testing.T) {
	source := `EXPECT_EQ("en-US,en", HttpUtil::ExpandLanguageList("en-US"));
  EXPECT_EQ("en-US,en,fr",
            HttpUtil::ExpandLanguageList("en-US, fr"));`
	got := mustExtract(t, Anchor{Kind: KindCapture, Symbol: `(?s)EXPECT_EQ\(\s*"([^"]*)",\s*HttpUtil::ExpandLanguageList\(\s*"([^"]*)"\s*\)\s*\)`}, source, defines{})
	if want := []string{"en-US,en\ten-US", "en-US,en,fr\ten-US, fr"}; !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestGNListReadsTheAssignmentOnly(t *testing.T) {
	source := `pseudolocales = [ "ar-XB", "en-XA" ]
all_chrome_locales =
    [
      "af",
      "sr-Latn",  # "-b+sr+Latn" in .xml
    ] + pseudolocales
if (is_ios) {
  all_chrome_locales -= [ "af" ]
}`
	got := mustExtract(t, Anchor{Kind: KindGNList, Symbol: "all_chrome_locales"}, source, defines{})
	if want := []string{"af", "sr-Latn"}; !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRegionStringsSkipComments(t *testing.T) {
	source := `constexpr auto kAcceptLanguageList = std::to_array<LanguageTag>({
    GetKnownLanguageTag("af"),  // "Afrikaans"
#if BUILDFLAG(ENABLE_PSEUDOLOCALES)
    GetKnownLanguageTag("ar-XB"),
#endif
});
constexpr auto kOther = std::to_array<LanguageTag>({GetKnownLanguageTag("zz")});`
	got := mustExtract(t, Anchor{Kind: KindRegionStrings, Symbol: `kAcceptLanguageList\s*=`}, source, defines{})
	if want := []string{"af", "ar-XB"}; !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestGRDMessageFallsBackToTheSourceText(t *testing.T) {
	grd := `<outputs>
    <output filename="components_locale_settings_de.pak" type="data_package" lang="de" />
    <output filename="components_locale_settings_ms.pak" type="data_package" lang="ms" />
    <output filename="components_locale_settings_nb.pak" type="data_package" lang="no" />
    <output filename="components_locale_settings_ur.pak" type="data_package" lang="ur" />
  </outputs>
  <translations>
    <file path="strings/components_locale_settings_de.xtb" lang="de" />
    <file path="strings/components_locale_settings_ms.xtb" lang="ms" />
    <file path="strings/components_locale_settings_nb.xtb" lang="no" />
  </translations>
  <message name="IDS_ACCEPT_LANGUAGES" use_name_for_id="true">
    en-US,en
  </message>`
	files := map[string]string{
		"components/strings/components_locale_settings_de.xtb": `<translation id="IDS_ACCEPT_LANGUAGES">de-DE,de,en-US,en</translation>`,
		"components/strings/components_locale_settings_ms.xtb": `<translationbundle lang="ms">
</translationbundle>`,
		"components/strings/components_locale_settings_nb.xtb": `<translation id="IDS_ACCEPT_LANGUAGES">nb-NO,nb,no,nn,en-US,en</translation>`,
	}
	read := func(path string) ([]byte, error) { return []byte(files[path]), nil }
	got, err := extractGRDMessage(read, "components/components_locale_settings.grd", grd, "IDS_ACCEPT_LANGUAGES")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"de=de-DE,de,en-US,en", "ms=en-US,en", "nb=nb-NO,nb,no,nn,en-US,en", "ur=en-US,en"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	branches := grd + `<if expr="is_ios"><then>
    <output filename="components_locale_settings_de.pak" type="data_package" lang="ms" />
  </then></if>`
	if _, err := extractGRDMessage(read, "components/components_locale_settings.grd", branches, "IDS_ACCEPT_LANGUAGES"); err == nil {
		t.Fatal("a pak locale with two values in two branches extracted one of them")
	}
}

func TestCommentsInsideLiteralsAreKept(t *testing.T) {
	strings := mustExtract(t, Anchor{Kind: KindStringList, Symbol: "kLinks"},
		`const std::vector<std::string> kLinks = {"https://example.com/a", /* x */ "plain", R"(a "quoted" */* b)"};`, defines{})
	if !slices.Equal(strings, []string{"https://example.com/a", "plain", `a "quoted" */* b`}) {
		t.Fatalf("got %q", strings)
	}
	calls := mustExtract(t, Anchor{Kind: KindCalls}, "// accepts */* here\nSSL_set_foo(ssl);\nconst char* u = \"http://x\"; SSL_set_bar(ssl);\nint n = 1'000; SSL_set_baz(ssl);", defines{})
	if !slices.Equal(calls, []string{"SSL_set_bar", "SSL_set_baz", "SSL_set_foo"}) {
		t.Fatalf("got %q", calls)
	}
}

func TestEachLexerBranchKeepsTheCallsOutsideComments(t *testing.T) {
	for name, source := range map[string]string{
		"digit separator":      "int n = 1'000; // SSL_set_hidden(ssl)\nSSL_set_real(ssl);",
		"raw string delimiter": "const char* s = R\"x(a )\" b)x\"; // SSL_set_hidden(ssl)\nSSL_set_real(ssl);",
		"char literal":         "char q = '\"'; // SSL_set_hidden(ssl)\nSSL_set_real(ssl);",
		"escaped quote":        "const char* s = \"a\\\"b // kept\"; SSL_set_real(ssl); // SSL_set_hidden(ssl)",
	} {
		got, err := extract(Anchor{Name: name, Kind: KindCalls}, []byte(source), defines{})
		if err != nil || !slices.Equal(got, []string{"SSL_set_real"}) {
			t.Fatalf("%s: got %q %v, want only SSL_set_real", name, got, err)
		}
	}
}

func TestEmptyListsFail(t *testing.T) {
	for _, anchor := range []Anchor{
		{Kind: KindDefines, Symbol: "SSL_SIGN_"},
		{Kind: KindStringList, Symbol: "kEmpty"},
		{Kind: KindIdentList, Symbol: "kEmpty", Tokens: `SSL_SIGN_\w+`},
		{Kind: KindStructList, Symbol: "kEmpty"},
	} {
		source := "enum ssl_sign_t { SSL_SIGN_RSA_PKCS1_SHA256 = 0x0401 };\nconst char* kEmpty[] = {};\nconst std::vector<std::string> kEmpty = {};"
		if _, err := extract(anchor, []byte(source), defines{}); err == nil {
			t.Fatalf("kind %d returned no error on an empty list", anchor.Kind)
		}
	}
}

func TestStructListKeepsNestedAggregatesWhole(t *testing.T) {
	got := mustExtract(t, Anchor{Kind: KindStructList, Symbol: "kEntries"},
		"const Entry kEntries[] = {\n    {.group_id = X, .extra = {.a = 1, .b = 2}},\n};", defines{})
	if !slices.Equal(got, []string{"group_id=X extra={.a = 1, .b = 2}"}) {
		t.Fatalf("got %q", got)
	}
}

func TestKeyedDiffReportsOnlyFlips(t *testing.T) {
	before, _ := keyed([]string{"kA=ENABLED", "kB=DISABLED", "kGone=ENABLED"})
	after, _ := keyed([]string{"kA=ENABLED", "kB=ENABLED", "kNew=DISABLED"})
	var out bytes.Buffer
	writeKeyedDiff(&out, before, after)
	want := "  ~ kB: DISABLED -> ENABLED\n  + kNew=DISABLED\n  - removed 1: kGone\n"
	if out.String() != want {
		t.Fatalf("got %q, want %q", out.String(), want)
	}
}
