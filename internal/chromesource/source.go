package chromesource

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

type Repo string

const (
	Chromium  Repo = "chromium"
	BoringSSL Repo = "boringssl"
	Quiche    Repo = "quiche"
	WebRTC    Repo = "webrtc"
)

type Source struct {
	Dir       string
	Version   string
	Revisions map[Repo]string
	Offline   bool
	client    *http.Client
}

var repoPrefixes = map[Repo]string{
	Chromium:  "",
	BoringSSL: "third_party/boringssl/src",
	Quiche:    "net/third_party/quiche/src",
	WebRTC:    "third_party/webrtc",
}

var repoURLs = map[Repo]string{
	Chromium:  "https://chromium.googlesource.com/chromium/src/+/",
	BoringSSL: "https://boringssl.googlesource.com/boringssl/+/",
	Quiche:    "https://quiche.googlesource.com/quiche/+/",
	WebRTC:    "https://webrtc.googlesource.com/src/+/",
}

var depsRevisions = map[Repo]*regexp.Regexp{
	BoringSSL: regexp.MustCompile(`'boringssl_revision':\s*'([0-9a-f]{40})'`),
	Quiche:    regexp.MustCompile(`'quiche_revision':\s*'([0-9a-f]{40})'`),
	WebRTC:    regexp.MustCompile(`Var\('webrtc_git'\)\s*\+\s*'/src\.git'\s*\+\s*'@'\s*\+\s*'([0-9a-f]{40})'`),
}

var errNotFound = errors.New("not found upstream")

func Open(sourcesDir, version string, offline bool) (*Source, error) {
	source := &Source{
		Dir:       filepath.Join(sourcesDir, version),
		Version:   version,
		Revisions: map[Repo]string{Chromium: "refs/tags/" + version},
		Offline:   offline,
		client:    &http.Client{Timeout: 60 * time.Second},
	}
	deps, err := source.Read(Chromium, "DEPS")
	if err != nil {
		return nil, fmt.Errorf("DEPS of %s: %w", version, err)
	}
	for repo, pattern := range depsRevisions {
		match := pattern.FindSubmatch(deps)
		if match == nil {
			return nil, fmt.Errorf("DEPS of %s pins no %s revision", version, repo)
		}
		source.Revisions[repo] = string(match[1])
	}

	return source, nil
}

func (s *Source) LocalPath(repo Repo, path string) string {
	return filepath.Join(s.Dir, repoPrefixes[repo], path)
}

func (s *Source) Read(repo Repo, path string) ([]byte, error) {
	local := s.LocalPath(repo, path)
	if data, err := os.ReadFile(local); err == nil {
		return data, nil
	}
	if s.Offline {
		return nil, fmt.Errorf("%s: %w", local, os.ErrNotExist)
	}
	revision, ok := s.Revisions[repo]
	if !ok {
		return nil, fmt.Errorf("no %s revision for %s", repo, s.Version)
	}
	data, err := s.fetch(repoURLs[repo] + revision + "/" + path + "?format=TEXT")
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", repo, path, err)
	}
	if err := os.MkdirAll(filepath.Dir(local), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(local, data, 0o644); err != nil {
		return nil, err
	}

	return data, nil
}

func (s *Source) fetch(url string) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 2 * time.Second)
		}
		response, err := s.client.Get(url)
		if err != nil {
			lastErr = err
			continue
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode == http.StatusNotFound {
			return nil, errNotFound
		}
		if response.StatusCode != http.StatusOK || err != nil {
			lastErr = fmt.Errorf("%s: status %d %v", url, response.StatusCode, err)
			continue
		}

		return base64.StdEncoding.DecodeString(string(body))
	}

	return nil, lastErr
}
