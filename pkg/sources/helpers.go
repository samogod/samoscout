package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"github.com/samogod/samoscout/pkg/session"
)

const browserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

const maxResponseBytes = 64 << 20

type httpStatusError struct {
	Code int
	Body string
}

func (e *httpStatusError) Error() string {
	if e.Body != "" {
		return fmt.Sprintf("unexpected status %d: %s", e.Code, e.Body)
	}
	return fmt.Sprintf("unexpected status %d", e.Code)
}

func fetch(ctx context.Context, s *session.Session, method, url string, body io.Reader, headers map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("User-Agent", browserUserAgent)
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := s.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		snippet := strings.TrimSpace(string(data))
		if len(snippet) > 200 {
			snippet = snippet[:200]
		}
		return data, &httpStatusError{Code: resp.StatusCode, Body: snippet}
	}

	return data, nil
}

func fetchJSON(ctx context.Context, s *session.Session, method, url string, body io.Reader, headers map[string]string, out interface{}) error {
	if headers == nil {
		headers = map[string]string{}
	}
	if _, ok := headers["Accept"]; !ok {
		headers["Accept"] = "application/json"
	}
	data, err := fetch(ctx, s, method, url, body, headers)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("failed to decode JSON: %w", err)
	}
	return nil
}

var urlEscapeReplacer = strings.NewReplacer(
	"%252f", "/", "%252F", "/", "%2f", "/", "%2F", "/", "%3a", ":", "%3A", ":",
	"\\u002f", "/", "\\u002F", "/", "\\/", "/", "%40", "@",
)

var (
	extractorMu    sync.Mutex
	extractorCache = map[string]*regexp.Regexp{}
)

func subdomainRegexp(domain string) *regexp.Regexp {
	domain = strings.ToLower(strings.TrimSpace(domain))
	extractorMu.Lock()
	defer extractorMu.Unlock()
	if re, ok := extractorCache[domain]; ok {
		return re
	}
	re := regexp.MustCompile(`(?i)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+` + regexp.QuoteMeta(domain) + `\b`)
	extractorCache[domain] = re
	return re
}

func extractSubdomains(text, domain string) []string {
	text = urlEscapeReplacer.Replace(text)
	matches := subdomainRegexp(domain).FindAllString(text, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if host := normalizeHost(m, domain); host != "" {
			out = append(out, host)
		}
	}
	return out
}

func normalizeHost(host, domain string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	domain = strings.ToLower(strings.TrimSpace(domain))
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if i := strings.LastIndex(host, "@"); i >= 0 {
		host = host[i+1:]
	}
	if i := strings.LastIndex(host, ":"); i >= 0 {
		host = host[:i]
	}
	host = strings.TrimPrefix(host, "*.")
	host = strings.Trim(host, ".")
	if host == "" || len(host) > 253 || strings.Contains(host, "..") {
		return ""
	}
	if host != domain && !strings.HasSuffix(host, "."+domain) {
		return ""
	}
	for _, r := range host {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' || r == '_') {
			return ""
		}
	}
	return host
}

type emitter struct {
	name    string
	domain  string
	results chan<- Result
	seen    map[string]struct{}
}

func newEmitter(name, domain string, results chan<- Result) *emitter {
	return &emitter{name: name, domain: domain, results: results, seen: map[string]struct{}{}}
}

func (e *emitter) host(ctx context.Context, raw string) bool {
	host := normalizeHost(raw, e.domain)
	if host == "" {
		return true
	}
	if _, ok := e.seen[host]; ok {
		return true
	}
	e.seen[host] = struct{}{}
	select {
	case e.results <- Result{Source: e.name, Value: host, Type: "subdomain"}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (e *emitter) text(ctx context.Context, text string) bool {
	for _, h := range extractSubdomains(text, e.domain) {
		if !e.host(ctx, h) {
			return false
		}
	}
	return true
}

func (e *emitter) err(ctx context.Context, err error) {
	select {
	case e.results <- Result{Source: e.name, Error: err}:
	case <-ctx.Done():
	}
}

func (e *emitter) count() int {
	return len(e.seen)
}
