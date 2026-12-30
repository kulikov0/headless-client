package chromesource

import (
	"regexp"
	"slices"
	"strings"
)

const (
	ConfigSetPrefix     = "config.sets "
	ConfigHandoffPrefix = "config.handoffs "
)

var configType = `((?:\w+::)*)\b(SSLConfig|SSLContextConfig|QuicSSLConfig|SSLClientContext|SSLConfigServiceMojo)\b`

var (
	configStruct   = regexp.MustCompile(`\bstruct\s+(?:\w+_EXPORT\s+)?` + configType + `\s*\{`)
	configMethod   = regexp.MustCompile(configType + `::(\w+)\s*\(`)
	configVariable = regexp.MustCompile(`(\bconst\s+)?` + configType + `\s*[&*]?\s*\b(\w+)\s*[;=,)]`)
	calleeName     = regexp.MustCompile(`([\w:]+(?:<[^<>()]*>)?)\s*$`)
	memberSkip     = regexp.MustCompile(`^(?:using|friend|static|enum|struct|class|typedef)\b|\boperator\b|\(`)
)

// Variables are found by their declared type, so a mojom type of the same name
// is told apart by its namespace.
func ConfigSets(source string) (sets, handoffs []string) {
	text := stripComments(source)
	add := func(list *[]string, value string) {
		if !slices.Contains(*list, value) {
			*list = append(*list, value)
		}
	}
	for _, location := range configStruct.FindAllStringSubmatchIndex(text, -1) {
		if strings.Contains(text[location[2]:location[3]], "mojom::") {
			continue
		}
		typeName := text[location[4]:location[5]]
		end := matching(text, location[1]-1)
		if end < 0 {
			continue
		}
		for _, member := range structMembers(text[location[1]:end]) {
			add(&sets, typeName+"."+member)
		}
	}
	for _, location := range configMethod.FindAllStringSubmatchIndex(text, -1) {
		if strings.Contains(text[location[2]:location[3]], "mojom::") {
			continue
		}
		closing := matching(text, location[1]-1)
		if closing < 0 {
			continue
		}
		rest := strings.TrimSpace(text[closing+1:])
		rest = strings.TrimSpace(strings.TrimPrefix(rest, "const"))
		if strings.HasPrefix(rest, "{") || strings.HasPrefix(rest, ":") {
			add(&sets, text[location[4]:location[5]]+"."+text[location[6]:location[7]])
		}
	}
	variables := configVariable.FindAllStringSubmatchIndex(text, -1)
	declared := map[int]bool{}
	for _, location := range variables {
		declared[location[8]] = true
	}
	for _, location := range variables {
		if location[2] >= 0 || strings.Contains(text[location[4]:location[5]], "mojom::") {
			continue
		}
		typeName, name := text[location[6]:location[7]], text[location[8]:location[9]]
		written := regexp.MustCompile(`\b` + name + `(?:\.|->)(\w+)\s*(?:\[[^\]]*\]\s*)?(?:=[^=]|\.(?:clear|push_back|emplace_back|insert|assign|erase|emplace|reset|resize|swap)\s*\()`)
		for _, write := range written.FindAllStringSubmatch(text, -1) {
			add(&sets, typeName+"."+write[1])
		}
		for _, use := range regexp.MustCompile(`\b`+name+`\b`).FindAllStringIndex(text, -1) {
			if declared[use[0]] {
				continue
			}
			if callee := enclosingCall(text, use[0], use[1]); callee != "" {
				add(&handoffs, typeName+" "+callee)
			}
		}
	}
	slices.Sort(sets)
	slices.Sort(handoffs)

	return sets, handoffs
}

func structMembers(body string) []string {
	var members []string
	depth, start := 0, 0
	for index := 0; index < len(body); index++ {
		if isLiteralStart(body, index) {
			index = literalEnd(body, index)
			continue
		}
		switch body[index] {
		case '{', '(', '[':
			depth++
		case '}', ')', ']':
			depth--
		case ';':
			if depth != 0 {
				continue
			}
			statement := strings.TrimSpace(body[start:index])
			start = index + 1
			for _, access := range []string{"public:", "private:", "protected:"} {
				statement = strings.TrimSpace(strings.TrimPrefix(statement, access))
			}
			declaration, _, _ := strings.Cut(statement, "=")
			declaration, _, _ = strings.Cut(declaration, "{")
			if declaration == "" || memberSkip.MatchString(declaration) {
				continue
			}
			if names := identifier.FindAllString(declaration, -1); len(names) > 1 {
				members = append(members, names[len(names)-1])
			}
		}
	}

	return members
}

func enclosingCall(text string, start, end int) string {
	rest := strings.TrimLeft(text[end:], " \t\n")
	if strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, "->") || strings.HasPrefix(rest, "(") || strings.HasPrefix(rest, "[") {
		return ""
	}
	if before := strings.TrimRight(text[:start], " \t\n&*"); strings.HasSuffix(before, ".") || strings.HasSuffix(before, "->") {
		return ""
	}
	depth := 0
	for index := start - 1; index >= 0; index-- {
		switch text[index] {
		case ')', ']':
			depth++
		case '(', '[':
			if depth > 0 {
				depth--
				continue
			}
			if text[index] == '[' {
				return ""
			}
			match := calleeName.FindStringSubmatchIndex(text[:index])
			if match == nil {
				return ""
			}
			if callee := text[match[2]:match[3]]; callee != "std::move" {
				return callee
			}
			return enclosingCall(text, match[2], matching(text, index)+1)
		case ';', '{', '}':
			if depth == 0 {
				return ""
			}
		}
	}

	return ""
}
