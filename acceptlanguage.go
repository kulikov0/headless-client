package headless

import "strings"

// Locale is a Chrome UI language. Chrome takes its default Accept-Language
// from it.
type Locale string

// Language is a language that Chrome's language settings accept.
type Language string

// maxAcceptLanguages is kMaxAcceptLanguage of kReduceAcceptLanguageCount.
const maxAcceptLanguages = 10

// WithUILocale sets the Accept-Language that Chrome with this UI language
// sends by default. A value other than the Locale constants gives the en-US
// default.
func (p Profile) WithUILocale(locale Locale) Profile {
	languages, ok := localeLanguages[locale]
	if !ok {
		languages = localeLanguages[LocaleEnUS]
	}
	p.acceptLanguage = acceptLanguage(languages)
	return p
}

// WithLanguages sets the Accept-Language that Chrome sends for this list in
// its language settings. Values other than the Language constants are dropped.
func (p Profile) WithLanguages(languages ...Language) Profile {
	var accepted []string
	for _, language := range languages {
		if acceptedLanguages[language] {
			accepted = append(accepted, string(language))
		}
	}
	p.acceptLanguage = acceptLanguage(strings.Join(accepted, ","))
	return p
}

// acceptLanguage builds the header from a language list as
// ProfileNetworkContextService::ComputeAcceptLanguage does.
func acceptLanguage(languages string) string {
	return generateAcceptLanguageHeader(expandLanguageList(languagesWithMaxCount(languages)))
}

// languagesWithMaxCount is language::GetLanguagesWithMaxCount.
func languagesWithMaxCount(languages string) string {
	split := strings.Split(languages, ",")
	if len(split) <= maxAcceptLanguages {
		return languages
	}
	for index := range split[:maxAcceptLanguages] {
		split[index] = strings.TrimSpace(split[index])
	}

	return strings.Join(split[:maxAcceptLanguages], ",")
}

// expandLanguageList is HttpUtil::ExpandLanguageList: each language is
// followed by its base language unless the next one shares it.
func expandLanguageList(languages string) string {
	if languages == "" {
		return ""
	}
	split := strings.Split(languages, ",")
	var out []string
	add := func(language string) {
		for _, seen := range out {
			if seen == language {
				return
			}
		}
		out = append(out, language)
	}
	for index, language := range split {
		language = strings.TrimSpace(language)
		add(language)
		base := baseLanguageCode(language)
		if base == "x" || base == "i" {
			continue
		}
		if index+1 >= len(split) || baseLanguageCode(strings.TrimSpace(split[index+1])) != base {
			add(base)
		}
	}

	return strings.Join(out, ",")
}

func baseLanguageCode(language string) string {
	base, _, _ := strings.Cut(language, "-")
	return strings.TrimSpace(base)
}

// generateAcceptLanguageHeader is HttpUtil::GenerateAcceptLanguageHeader: q
// falls by 0.1 from an implicit 1.0 and stays at 0.1.
func generateAcceptLanguageHeader(languages string) string {
	var out strings.Builder
	quality := 10
	for _, language := range strings.Split(languages, ",") {
		if language == "" {
			continue
		}
		if quality == 10 {
			out.WriteString(language)
		} else {
			out.WriteString("," + language + ";q=0." + string(rune('0'+quality)))
		}
		if quality > 1 {
			quality--
		}
	}

	return out.String()
}
