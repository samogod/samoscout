package sources

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/samogod/samoscout/pkg/session"
)

type IntelX struct{}

const (
	intelxDefaultHost = "2.intelx.io"
	intelxMaxPolls    = 30
	intelxPollDelay   = time.Second
)

type intelxSearchRequest struct {
	Term       string
	Maxresults int
	Media      int
	Target     int
	Terminate  []int
	Timeout    int
}

type intelxSearchResponse struct {
	ID     string `json:"id"`
	Status int    `json:"status"`
}

type intelxResultResponse struct {
	Selectors []struct {
		Selectvalue string `json:"selectorvalue"`
	} `json:"selectors"`
	Status int `json:"status"`
}

func (x *IntelX) Name() string {
	return "intelx"
}

func (x *IntelX) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(x.Name(), domain, results)

		host, key := intelxParseKey(s.Keys.IntelX)
		if key == "" {
			out.err(ctx, fmt.Errorf("intelx: API key not configured"))
			return
		}

		body, err := json.Marshal(intelxSearchRequest{
			Term:       domain,
			Maxresults: 100000,
			Media:      0,
			Target:     1,
			Timeout:    20,
		})
		if err != nil {
			out.err(ctx, err)
			return
		}

		var search intelxSearchResponse
		searchURL := fmt.Sprintf("https://%s/phonebook/search?k=%s", host, url.QueryEscape(key))
		if err := fetchJSON(ctx, s, http.MethodPost, searchURL, bytes.NewReader(body),
			map[string]string{"Content-Type": "application/json"}, &search); err != nil {
			out.err(ctx, fmt.Errorf("search: %w", err))
			return
		}
		if search.ID == "" {
			out.err(ctx, fmt.Errorf("search: no search id returned (status %d)", search.Status))
			return
		}

		resultsURL := fmt.Sprintf("https://%s/phonebook/search/result?k=%s&id=%s&limit=10000",
			host, url.QueryEscape(key), url.QueryEscape(search.ID))
		for poll := 0; poll < intelxMaxPolls; poll++ {
			var resp intelxResultResponse
			if err := fetchJSON(ctx, s, http.MethodGet, resultsURL, nil, nil, &resp); err != nil {
				out.err(ctx, fmt.Errorf("results: %w", err))
				return
			}
			for _, sel := range resp.Selectors {
				if !out.host(ctx, sel.Selectvalue) {
					return
				}
			}

			switch resp.Status {
			case 0:
			case 3:
				timer := time.NewTimer(intelxPollDelay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			default:
				return
			}
		}
	}()

	return results
}

func intelxParseKey(raw string) (host, key string) {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "https://")
	raw = strings.TrimPrefix(raw, "http://")
	host = intelxDefaultHost
	key = raw
	if i := strings.LastIndex(raw, ":"); i >= 0 {
		key = strings.TrimSpace(raw[i+1:])
		if h := strings.Trim(strings.TrimSpace(raw[:i]), "/"); h != "" {
			host = h
		}
	}
	return host, key
}
