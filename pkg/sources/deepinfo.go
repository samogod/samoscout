package sources

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/samogod/samoscout/pkg/session"
)

type DeepInfo struct{}

const (
	deepinfoPageSize = 100
	deepinfoMaxPages = 100
)

type deepinfoResponse struct {
	Results []struct {
		Punycode  string `json:"punycode"`
		Domain    string `json:"domain"`
		Subdomain string `json:"subdomain"`
	} `json:"results"`
	ResultCount int `json:"result_count"`
}

func (d *DeepInfo) Name() string {
	return "deepinfo"
}

func (d *DeepInfo) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(d.Name(), domain, results)

		if s.Keys.DeepInfo == "" {
			out.err(ctx, errors.New("deepinfo: API key not configured"))
			return
		}

		for page := 1; page <= deepinfoMaxPages; page++ {
			q := url.Values{"domain": {domain}, "page": {fmt.Sprint(page)}}
			var resp deepinfoResponse
			err := fetchJSON(ctx, s, http.MethodGet, "https://api.deepinfo.com/v1/discovery/subdomain-finder?"+q.Encode(), nil,
				map[string]string{"apikey": s.Keys.DeepInfo, "Accept": "application/json"}, &resp)
			if err != nil {
				var se *httpStatusError
				if errors.As(err, &se) && (se.Code == http.StatusUnauthorized || se.Code == http.StatusForbidden) {
					err = fmt.Errorf("invalid API key: %w", err)
				}
				out.err(ctx, fmt.Errorf("page %d: %w", page, err))
				return
			}

			before := out.count()
			for _, r := range resp.Results {
				if !out.host(ctx, r.Punycode) || !out.host(ctx, r.Domain) || !out.host(ctx, r.Subdomain) {
					return
				}
			}

			if len(resp.Results) == 0 || out.count() == before || resp.ResultCount <= deepinfoPageSize*page {
				return
			}
		}
	}()

	return results
}
