package headless

import (
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/kulikov0/headless-client/internal/chromesource"
)

var cppStringLiteral = regexp.MustCompile(`"([^"]*)"`)

func TestLanguageTablesMatchTheChromiumSource(t *testing.T) {
	source := measuredSource(t)
	locales, languages, err := chromesource.LanguageTables(source)
	if err != nil {
		t.Fatal(err)
	}
	want := map[Locale]string{}
	for _, locale := range locales {
		want[Locale(locale.Locale)] = locale.Languages
	}
	accepted := map[Language]bool{}
	for _, language := range languages {
		accepted[Language(language)] = true
	}
	if !reflect.DeepEqual(localeLanguages, want) || !reflect.DeepEqual(acceptedLanguages, accepted) {
		t.Fatalf("languages.go does not hold the locales and languages of chrome %s; run: go run ./internal/cmd/chromesource languages %s languages.go", source.Version, source.Version)
	}
}

func TestAcceptLanguageDefaultIsTheLocaleResource(t *testing.T) {
	source := measuredSource(t)
	got := source.Value("language.pref_default")
	if len(got) != 1 || strings.Join(strings.Fields(got[0]), "") != "l10n_util::GetStringUTF8(IDS_ACCEPT_LANGUAGES)" {
		t.Fatalf("chrome %s registers kAcceptLanguages with %q, not the locale's IDS_ACCEPT_LANGUAGES; WithUILocale no longer gives Chrome's default", source.Version, got)
	}
	if got := sourceDeclarations(source, "params.", chromesource.ParamReadPrefix)["kMaxAcceptLanguage"]; got != strconv.Itoa(maxAcceptLanguages) {
		t.Fatalf("chrome %s keeps kMaxAcceptLanguage = %s languages, the library %d", source.Version, got, maxAcceptLanguages)
	}
}

// The cases are Chromium's own tests of the two functions, read off the
// snapshot.
func TestAcceptLanguageFollowsTheChromiumTests(t *testing.T) {
	source := measuredSource(t)
	for _, entry := range source.Value("language.expand_cases") {
		want, input, _ := strings.Cut(entry, "\t")
		if got := expandLanguageList(input); got != want {
			t.Fatalf("expandLanguageList(%q) = %q, chromium's test wants %q", input, got, want)
		}
	}
	for _, entry := range source.Value("language.header_cases") {
		input, expectation, _ := strings.Cut(entry, "\t")
		var want string
		if !strings.Contains(expectation, "header.empty()") {
			for _, literal := range cppStringLiteral.FindAllStringSubmatch(expectation, -1) {
				want += literal[1]
			}
		}
		if got := generateAcceptLanguageHeader(input); got != want {
			t.Fatalf("generateAcceptLanguageHeader(%q) = %q, chromium's test wants %q", input, got, want)
		}
	}
	if len(source.Value("language.expand_cases")) == 0 || len(source.Value("language.header_cases")) == 0 {
		t.Fatalf("the chrome %s snapshot holds no accept language test case", source.Version)
	}
}

func TestAcceptLanguageFromTheUILocale(t *testing.T) {
	if got := ChromeWindows.WithUILocale(LocaleRu).Headers(DestDocument).Get("Accept-Language"); got != "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7" {
		t.Fatalf("ru gives %q", got)
	}
	if ChromeWindows.Headers(DestDocument).Get("Accept-Language") != ChromeWindows.WithUILocale(LocaleRu).Headers(DestDocument).Get("Accept-Language") {
		t.Fatal("ChromeWindows no longer sends the ru default")
	}
	if got := ChromeWindows.WithUILocale(Locale("kk")).Headers(DestDocument).Get("Accept-Language"); got != "en-US,en;q=0.9" {
		t.Fatalf("a value outside the Locale constants gives %q, want the en-US default", got)
	}
}

func TestAcceptLanguageFromTheLanguageList(t *testing.T) {
	twelve := []Language{LanguageDeCH, LanguageFr, LanguageEnUS, LanguageIt, LanguageEs, LanguagePtBR, LanguageNl, LanguageSv, LanguageDa, LanguageFi, LanguageNb, LanguagePl}
	want := "de-CH,de;q=0.9,fr;q=0.8,en-US;q=0.7,en;q=0.6,it;q=0.5,es;q=0.4,pt-BR;q=0.3,pt;q=0.2,nl;q=0.1,sv;q=0.1,da;q=0.1,fi;q=0.1"
	if got := ChromeWindows.WithLanguages(twelve...).Headers(DestDocument).Get("Accept-Language"); got != want {
		t.Fatalf("twelve languages give %q, want the first ten expanded: %q", got, want)
	}
	if got := ChromeWindows.WithLanguages(LanguageRu, Language("xx-YY"), LanguageEnUS).Headers(DestDocument).Get("Accept-Language"); got != "ru,en-US;q=0.9,en;q=0.8" {
		t.Fatalf("a value outside the Language constants stays in %q", got)
	}
	if _, set := ChromeWindows.WithLanguages().Headers(DestDocument)["Accept-Language"]; set {
		t.Fatal("an empty language list sends Accept-Language, chrome sends none")
	}
}
