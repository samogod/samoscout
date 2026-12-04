package sources

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/samogod/samoscout/pkg/session"
)

type Profundis struct{}

const (
	profundisURL          = "https://api.profundis.io/api/v2/common/data/subdomains"
	profundisMaxLineBytes = 1 << 20
)

func (p *Profundis) Name() string {
	return "profundis"
}

func (p *Profundis) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(p.Name(), domain, results)

		key := strings.TrimSpace(s.Keys.Profundis)
		if key == "" {
			out.err(ctx, fmt.Errorf("profundis: API key not configured"))
			return
		}

		body, err := json.Marshal(map[string]string{"domain": domain})
		if err != nil {
			out.err(ctx, err)
			return
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, profundisURL, bytes.NewReader(body))
		if err != nil {
			out.err(ctx, fmt.Errorf("failed to create request: %w", err))
			return
		}
		req.Header.Set("User-Agent", browserUserAgent)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-API-KEY", key)
		req.Header.Set("Accept", "text/event-stream")

		resp, err := s.Client.Do(req)
		if err != nil {
			out.err(ctx, fmt.Errorf("request failed: %w", err))
			return
		}
		defer resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			snippet := strings.TrimSpace(string(data))
			if len(snippet) > 200 {
				snippet = snippet[:200]
			}
			out.err(ctx, &httpStatusError{Code: resp.StatusCode, Body: snippet})
			return
		}

		scanner := bufio.NewScanner(io.LimitReader(resp.Body, maxResponseBytes))
		scanner.Buffer(make([]byte, 64*1024), profundisMaxLineBytes)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			if !out.text(ctx, line) {
				return
			}
		}
		if err := scanner.Err(); err != nil && ctx.Err() == nil {
			out.err(ctx, fmt.Errorf("failed to read stream: %w", err))
		}
	}()

	return results
}
