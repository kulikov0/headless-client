package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/kulikov0/headless-client/internal/chromesource"
)

const usage = `usage:
  chromesource snapshot [-sources DIR] [-out DIR] [-offline] VERSION
  chromesource diff [-sources DIR] OLD NEW
  chromesource trustanchors [-sources DIR] [-offline] VERSION FILE
  chromesource languages [-out DIR] VERSION FILE

snapshot reads the anchored files of VERSION from DIR/VERSION, fetching the
missing ones from googlesource at the release tag and the DEPS revisions, and
writes DIR/VERSION/snapshot.json and OUT/VERSION.json.
diff compares two snapshots and prints every anchored change.
trustanchors writes the certificates behind VERSION's trust anchor IDs to FILE
as PEM, each with its ID in a Trust-Anchor-ID header.
languages writes Go constants for the Windows UI locales and the accepted
languages of VERSION, read from its snapshot in OUT, to FILE.
`

func main() {
	if len(os.Args) < 2 {
		fail(usage)
	}
	command, arguments := os.Args[1], os.Args[2:]
	flags := flag.NewFlagSet(command, flag.ExitOnError)
	sources := flags.String("sources", defaultSources(), "chromium-sources working directory")
	out := flags.String("out", filepath.Join("testdata", "chromesource"), "where snapshot writes the fixture")
	offline := flags.Bool("offline", false, "read local files only")
	flags.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flags.Parse(arguments)

	switch command {
	case "snapshot":
		if flags.NArg() != 1 {
			fail(usage)
		}
		snapshot(*sources, *out, flags.Arg(0), *offline)
	case "trustanchors":
		if flags.NArg() != 2 {
			fail(usage)
		}
		trustAnchors(*sources, flags.Arg(0), flags.Arg(1), *offline)
	case "diff":
		if flags.NArg() != 2 {
			fail(usage)
		}
		diff(*sources, flags.Arg(0), flags.Arg(1))
	case "languages":
		if flags.NArg() != 2 {
			fail(usage)
		}
		languages(*out, flags.Arg(0), flags.Arg(1))
	default:
		fail(usage)
	}
}

func defaultSources() string {
	if value := os.Getenv("CHROMIUM_SOURCES"); value != "" {
		return value
	}

	return filepath.Join("..", "chromium-sources")
}

func snapshot(sources, out, version string, offline bool) {
	source, err := chromesource.Open(sources, version, offline)
	if err != nil {
		fail("%v\n", err)
	}
	result, err := chromesource.Build(source, chromesource.Manifest)
	if err != nil {
		fail("%v\n", err)
	}
	for _, path := range []string{filepath.Join(source.Dir, "snapshot.json"), filepath.Join(out, version+".json")} {
		if err := result.Write(path); err != nil {
			fail("%v\n", err)
		}
	}
	fmt.Printf("%s: %d values, %d watched regions, %d missing\n", version, len(result.Values), len(result.Watch), len(result.Missing))
	for name, reason := range result.Missing {
		fmt.Printf("  missing %s: %s\n", name, reason)
	}
}

func trustAnchors(sources, version, path string, offline bool) {
	source, err := chromesource.Open(sources, version, offline)
	if err != nil {
		fail("%v\n", err)
	}
	data, err := chromesource.TrustAnchorPEM(source)
	if err != nil {
		fail("%v\n", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		fail("%v\n", err)
	}
	fmt.Printf("%s: wrote %s\n", version, path)
}

func languages(out, version, path string) {
	snapshot, err := chromesource.Load(filepath.Join(out, version+".json"))
	if err != nil {
		fail("%v\n", err)
	}
	locales, languages, err := chromesource.LanguageTables(snapshot)
	if err != nil {
		fail("%v\n", err)
	}
	data, err := chromesource.LanguageTablesGo(version, locales, languages)
	if err != nil {
		fail("%v\n", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		fail("%v\n", err)
	}
	fmt.Printf("%s: wrote %d locales and %d languages to %s\n", version, len(locales), len(languages), path)
}

func diff(sources, older, newer string) {
	olderSource, olderSnapshot := loadSnapshot(sources, older)
	newerSource, newerSnapshot := loadSnapshot(sources, newer)
	chromesource.Diff(os.Stdout, olderSnapshot, newerSnapshot, olderSource, newerSource, chromesource.Manifest)
}

func loadSnapshot(sources, version string) (*chromesource.Source, *chromesource.Snapshot) {
	source, err := chromesource.Open(sources, version, true)
	if err != nil {
		fail("%v\n", err)
	}
	result, err := chromesource.Load(filepath.Join(source.Dir, "snapshot.json"))
	if err != nil {
		fail("%v, run: chromesource snapshot %s\n", err, version)
	}

	return source, result
}

func fail(format string, arguments ...any) {
	fmt.Fprintf(os.Stderr, format, arguments...)
	os.Exit(1)
}
