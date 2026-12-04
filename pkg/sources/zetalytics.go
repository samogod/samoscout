package sources

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/samogod/samoscout/pkg/session"
)

type ZETAlytics struct{}

const zetalyticsWindow = 90 * 24 * time.Hour

type zetalyticsResponse struct {
	Total   int `json:"total"`
	Results []struct {
		Qname  string `json:"qname"`
		Domain string `json:"domain"`
	} `json:"results"`
}

func (z *ZETAlytics) Name() string {
	return "zetalytics"
}

func (z *ZETAlytics) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(z.Name(), domain, results)

		if s.Keys.ZETAlytics == "" {
			out.err(ctx, errors.New("zetalytics: API key not configured"))
			return
		}

		q := url.Values{
			"q":       {domain},
			"token":   {s.Keys.ZETAlytics},
			"tsfield": {"last_seen"},
			"start":   {fmt.Sprint(time.Now().Add(-zetalyticsWindow).Unix())},
		}
		var resp zetalyticsResponse
		if err := fetchJSON(ctx, s, http.MethodGet, "https://zonecruncher.com/api/v1/subdomains?"+q.Encode(), nil, nil, &resp); err != nil {
			var se *httpStatusError
			if errors.As(err, &se) && (se.Code == http.StatusUnauthorized || se.Code == http.StatusForbidden) {
				err = fmt.Errorf("invalid API key: %w", err)
			}
			out.err(ctx, err)
			return
		}

		for _, r := range resp.Results {
			if !out.host(ctx, r.Qname) || !out.host(ctx, r.Domain) {
				return
			}
		}
	}()

	return results
}
