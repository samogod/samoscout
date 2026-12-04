package sources

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/samogod/samoscout/pkg/session"
)

type SOCRadar struct{}

func (r *SOCRadar) Name() string {
	return "socradar"
}

func (r *SOCRadar) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(r.Name(), domain, results)

		if s.Keys.SOCRadar == "" {
			out.err(ctx, errors.New("socradar: API key not configured"))
			return
		}

		q := url.Values{"key": {s.Keys.SOCRadar}, "entity": {domain}}
		var resp struct {
			Data struct {
				Subdomains []string `json:"subdomains"`
			} `json:"data"`
		}
		if err := fetchJSON(ctx, s, http.MethodGet, "https://platform.socradar.com/api/threat/analysis?"+q.Encode(), nil, nil, &resp); err != nil {
			var se *httpStatusError
			if errors.As(err, &se) {
				switch se.Code {
				case http.StatusUnauthorized, http.StatusForbidden:
					err = fmt.Errorf("invalid API key: %w", err)
				case http.StatusTooManyRequests:
					err = fmt.Errorf("rate limited: %w", err)
				}
			}
			out.err(ctx, err)
			return
		}

		for _, h := range resp.Data.Subdomains {
			if !out.host(ctx, h) {
				return
			}
		}
	}()

	return results
}
