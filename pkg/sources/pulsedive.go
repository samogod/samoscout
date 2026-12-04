package sources

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/samogod/samoscout/pkg/session"
)

type Pulsedive struct{}

func (p *Pulsedive) Name() string {
	return "pulsedive"
}

func (p *Pulsedive) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(p.Name(), domain, results)

		if s.Keys.Pulsedive == "" {
			out.err(ctx, errors.New("pulsedive: API key not configured"))
			return
		}

		q := url.Values{"q": {"ioc=" + domain}, "limit": {"1000"}, "key": {s.Keys.Pulsedive}}
		var resp struct {
			Results []struct {
				Indicator string `json:"indicator"`
			} `json:"results"`
		}
		if err := fetchJSON(ctx, s, http.MethodGet, "https://pulsedive.com/api/explore.php?"+q.Encode(), nil, nil, &resp); err != nil {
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

		for _, r := range resp.Results {
			if !out.host(ctx, r.Indicator) {
				return
			}
		}
	}()

	return results
}
