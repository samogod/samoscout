package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/samogod/samoscout/pkg/session"
)

type Onyphe struct{}

const (
	onyphePageSize = 1000
	onypheMaxPages = 10
)

type onypheResponse struct {
	Error   int             `json:"error"`
	Text    string          `json:"text"`
	Results []onypheRecord  `json:"results"`
	MaxPage json.RawMessage `json:"max_page"`
}

type onypheRecord struct {
	Subdomains json.RawMessage `json:"subdomains"`
	Hostname   json.RawMessage `json:"hostname"`
	Forward    json.RawMessage `json:"forward"`
	Reverse    json.RawMessage `json:"reverse"`
}

func (o *Onyphe) Name() string {
	return "onyphe"
}

func (o *Onyphe) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(o.Name(), domain, results)

		key := strings.TrimSpace(s.Keys.Onyphe)
		if key == "" {
			out.err(ctx, fmt.Errorf("onyphe: API key not configured"))
			return
		}
		headers := map[string]string{
			"Content-Type":  "application/json",
			"Authorization": "bearer " + key,
		}

		for page := 1; page <= onypheMaxPages; page++ {
			reqURL := fmt.Sprintf("https://www.onyphe.io/api/v2/search/?q=%s&page=%d&size=%d",
				url.QueryEscape("category:resolver domain:"+domain), page, onyphePageSize)

			var resp onypheResponse
			if err := fetchJSON(ctx, s, http.MethodGet, reqURL, nil, headers, &resp); err != nil {
				out.err(ctx, fmt.Errorf("page %d: %w", page, err))
				return
			}
			if resp.Error != 0 {
				out.err(ctx, fmt.Errorf("page %d: API error %d: %s", page, resp.Error, resp.Text))
				return
			}

			for _, r := range resp.Results {
				for _, field := range []json.RawMessage{r.Subdomains, r.Hostname, r.Forward, r.Reverse} {
					for _, h := range onypheStrings(field) {
						if !out.host(ctx, h) {
							return
						}
					}
				}
			}

			if len(resp.Results) == 0 || page >= onypheInt(resp.MaxPage) {
				return
			}
		}
	}()

	return results
}

func onypheInt(raw json.RawMessage) int {
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		return n
	}
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(str)); err == nil {
			return n
		}
	}
	return 0
}

func onypheStrings(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return list
	}
	var str string
	if err := json.Unmarshal(raw, &str); err == nil && str != "" {
		return []string{str}
	}
	return nil
}
