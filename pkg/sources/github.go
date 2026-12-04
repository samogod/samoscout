package sources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/samogod/samoscout/pkg/session"
)

type GitHub struct{}

const (
	githubAPIBase          = "https://api.github.com/"
	githubMaxPages         = 10
	githubMaxFiles         = 300
	githubWorkers          = 8
	githubMaxRetries       = 2
	githubMaxRateLimitWait = 60 * time.Second
)

type githubSearchResponse struct {
	TotalCount int          `json:"total_count"`
	Items      []githubItem `json:"items"`
}

type githubItem struct {
	Name        string `json:"name"`
	HTMLURL     string `json:"html_url"`
	TextMatches []struct {
		Fragment string `json:"fragment"`
	} `json:"text_matches"`
}

type githubFile struct {
	body []byte
	err  error
}

func (g *GitHub) Name() string {
	return "github"
}

func (g *GitHub) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(g.Name(), domain, results)

		token := strings.TrimSpace(s.Keys.GitHub)
		if token == "" {
			out.err(ctx, fmt.Errorf("github: API key not configured"))
			return
		}
		headers := map[string]string{
			"Accept":        "application/vnd.github.v3.text-match+json",
			"Authorization": "token " + token,
		}

		next := fmt.Sprintf("%ssearch/code?per_page=100&q=%s&sort=created&order=asc", githubAPIBase, url.QueryEscape(domain))
		visited := map[string]struct{}{}
		fetched, failed := 0, 0

		for page := 1; page <= githubMaxPages && next != ""; page++ {
			if _, ok := visited[next]; ok {
				break
			}
			visited[next] = struct{}{}

			body, header, err := githubSearch(ctx, s, next, headers)
			if err != nil {
				var se *httpStatusError
				if errors.As(err, &se) && se.Code == http.StatusUnauthorized {
					err = fmt.Errorf("invalid token: %w", err)
				}
				out.err(ctx, fmt.Errorf("search page %d: %w", page, err))
				break
			}

			var resp githubSearchResponse
			if err := json.Unmarshal(body, &resp); err != nil {
				out.err(ctx, fmt.Errorf("search page %d: failed to decode JSON: %w", page, err))
				break
			}
			if len(resp.Items) == 0 {
				break
			}

			var rawURLs []string
			for _, item := range resp.Items {
				if fetched >= githubMaxFiles {
					break
				}
				if raw := githubRawURL(item.HTMLURL); raw != "" {
					rawURLs = append(rawURLs, raw)
					fetched++
				}
			}
			files := make(chan githubFile, len(rawURLs))
			sem := make(chan struct{}, githubWorkers)
			for _, raw := range rawURLs {
				go func(raw string) {
					sem <- struct{}{}
					defer func() { <-sem }()
					body, err := fetch(ctx, s, http.MethodGet, raw, nil, nil)
					files <- githubFile{body: body, err: err}
				}(raw)
			}

			for _, item := range resp.Items {
				for _, m := range item.TextMatches {
					if !out.text(ctx, githubNormalize(m.Fragment)) {
						return
					}
				}
			}

			for i := 0; i < len(rawURLs); i++ {
				var f githubFile
				select {
				case f = <-files:
				case <-ctx.Done():
					return
				}
				if f.err != nil {
					var se *httpStatusError
					if !errors.As(f.err, &se) || se.Code != http.StatusNotFound {
						failed++
					}
					continue
				}
				if !out.text(ctx, githubNormalize(string(f.body))) {
					return
				}
			}

			next = githubNextLink(header.Get("Link"))
		}

		if failed > 0 {
			out.err(ctx, fmt.Errorf("%d of %d raw file fetches failed", failed, fetched))
		}
	}()

	return results
}

func githubSearch(ctx context.Context, s *session.Session, rawURL string, headers map[string]string) ([]byte, http.Header, error) {
	for attempt := 0; ; attempt++ {
		body, header, status, err := githubGet(ctx, s, rawURL, headers)
		if err != nil {
			return nil, nil, err
		}
		if status >= 200 && status <= 299 {
			return body, header, nil
		}

		snippet := strings.TrimSpace(string(body))
		if len(snippet) > 200 {
			snippet = snippet[:200]
		}
		statusErr := &httpStatusError{Code: status, Body: snippet}
		if status != http.StatusForbidden && status != http.StatusTooManyRequests {
			return nil, nil, statusErr
		}

		wait, limited := githubRateLimitWait(header)
		if !limited {
			return nil, nil, statusErr
		}
		if wait <= 0 || wait > githubMaxRateLimitWait || attempt >= githubMaxRetries || !githubCanWait(ctx, wait) {
			if wait > 0 {
				return nil, nil, fmt.Errorf("rate limit exceeded, resets in %s: %w", wait.Round(time.Second), statusErr)
			}
			return nil, nil, fmt.Errorf("rate limit exceeded: %w", statusErr)
		}

		timer := time.NewTimer(wait + time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func githubGet(ctx context.Context, s *session.Session, rawURL string, headers map[string]string) ([]byte, http.Header, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("User-Agent", browserUserAgent)
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := s.Client.Do(req)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, nil, 0, fmt.Errorf("failed to read response: %w", err)
	}
	return data, resp.Header, resp.StatusCode, nil
}

func githubRateLimitWait(header http.Header) (time.Duration, bool) {
	if ra := strings.TrimSpace(header.Get("Retry-After")); ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs >= 0 {
			if secs == 0 {
				secs = 1
			}
			return time.Duration(secs) * time.Second, true
		}
		return 0, true
	}
	if strings.TrimSpace(header.Get("X-RateLimit-Remaining")) == "0" {
		reset, err := strconv.ParseInt(strings.TrimSpace(header.Get("X-RateLimit-Reset")), 10, 64)
		if err != nil {
			return 0, true
		}
		wait := time.Until(time.Unix(reset, 0))
		if wait < time.Second {
			wait = time.Second
		}
		return wait.Round(time.Second), true
	}
	return 0, false
}

func githubCanWait(ctx context.Context, wait time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= wait {
		return false
	}
	return true
}

func githubNextLink(header string) string {
	for _, part := range strings.Split(header, ",") {
		segs := strings.Split(part, ";")
		if len(segs) < 2 {
			continue
		}
		link := strings.TrimSpace(segs[0])
		if !strings.HasPrefix(link, "<") || !strings.HasSuffix(link, ">") {
			continue
		}
		link = link[1 : len(link)-1]
		for _, p := range segs[1:] {
			p = strings.TrimSpace(p)
			if p == `rel="next"` || p == "rel=next" {
				if strings.HasPrefix(link, githubAPIBase) {
					return link
				}
				return ""
			}
		}
	}
	return ""
}

func githubRawURL(htmlURL string) string {
	if !strings.HasPrefix(htmlURL, "https://github.com/") {
		return ""
	}
	raw := strings.ReplaceAll(htmlURL, "https://github.com/", "https://raw.githubusercontent.com/")
	return strings.ReplaceAll(raw, "/blob/", "/")
}

func githubNormalize(content string) string {
	var b strings.Builder
	for _, line := range strings.Split(content, "\n") {
		if line == "" {
			continue
		}
		if unescaped, err := url.QueryUnescape(line); err == nil {
			line = unescaped
		}
		line = strings.ReplaceAll(line, `\t`, " ")
		line = strings.ReplaceAll(line, `\n`, " ")
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}
