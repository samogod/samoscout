package sources

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/samogod/samoscout/pkg/session"
)

type Trickest struct{}

const (
	trickestBaseURL   = "https://api.trickest.io/solutions/v1/public/solution/a7cba1f1-df07-4a5c-876a-953f178996be"
	trickestDatasetID = "a0a49ca9-03bb-45e0-aa9a-ad59082ebdfc"
	trickestPageSize  = 50
	trickestMaxPages  = 200
)

type trickestResponse struct {
	Results []struct {
		Hostname string `json:"hostname"`
	} `json:"results"`
}

func (t *Trickest) Name() string {
	return "trickest"
}

func (t *Trickest) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(t.Name(), domain, results)

		if s.Keys.Trickest == "" {
			out.err(ctx, errors.New("trickest: API key not configured"))
			return
		}
		headers := map[string]string{"Authorization": "Token " + s.Keys.Trickest}

		for page := 0; page < trickestMaxPages; page++ {
			u := fmt.Sprintf("%s/view?q=hostname%%20~%%20%%22.%s%%22&dataset_id=%s&limit=%d&offset=%d&select=hostname&orderby=hostname",
				trickestBaseURL, url.QueryEscape(domain), trickestDatasetID, trickestPageSize, page*trickestPageSize)

			var resp trickestResponse
			if err := fetchJSON(ctx, s, http.MethodGet, u, nil, headers, &resp); err != nil {
				var se *httpStatusError
				if errors.As(err, &se) && (se.Code == http.StatusUnauthorized || se.Code == http.StatusForbidden) {
					err = fmt.Errorf("invalid API key: %w", err)
				}
				out.err(ctx, fmt.Errorf("page %d: %w", page+1, err))
				return
			}

			before := out.count()
			for _, r := range resp.Results {
				if !out.host(ctx, r.Hostname) {
					return
				}
			}
			if len(resp.Results) == 0 || out.count() == before {
				return
			}
		}
	}()

	return results
}
