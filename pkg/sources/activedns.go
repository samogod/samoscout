package sources

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/samogod/samoscout/pkg/session"
)

type ActiveDNS struct{}

const (
	activednsQueryURL = "https://activedns.net/api/v1/query"
	activednsMaxPages = 50
)

type activednsResponse struct {
	Records []struct {
		Domain  string `json:"domain"`
		Aliases []struct {
			Name  string   `json:"name"`
			Chain []string `json:"chain"`
		} `json:"aliases"`
	} `json:"records"`
	HasMore    bool `json:"has_more"`
	NextCursor int  `json:"next_cursor"`
}

func (a *ActiveDNS) Name() string {
	return "activedns"
}

func (a *ActiveDNS) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(a.Name(), domain, results)

		key := strings.TrimSpace(s.Keys.ActiveDNS)
		if key == "" {
			out.err(ctx, fmt.Errorf("activedns: API key not configured"))
			return
		}

		headers := map[string]string{
			"Authorization": "Bearer " + key,
			"Accept":        "application/json",
			"User-Agent":    "samoscout",
		}

		cursor := 0
		for page := 1; page <= activednsMaxPages; page++ {
			params := url.Values{}
			params.Set("q", "*."+domain)
			if cursor > 0 {
				params.Set("cursor", strconv.Itoa(cursor))
			}

			var resp activednsResponse
			if err := fetchJSON(ctx, s, http.MethodGet, activednsQueryURL+"?"+params.Encode(), nil, headers, &resp); err != nil {
				var se *httpStatusError
				if cursor > 0 && errors.As(err, &se) && se.Code == http.StatusBadRequest {
					return
				}
				out.err(ctx, fmt.Errorf("page %d: %w", page, err))
				return
			}

			for _, rec := range resp.Records {
				if !out.text(ctx, rec.Domain) {
					return
				}
				for _, alias := range rec.Aliases {
					if !out.text(ctx, alias.Name) {
						return
					}
					for _, name := range alias.Chain {
						if !out.text(ctx, name) {
							return
						}
					}
				}
			}

			if !resp.HasMore || len(resp.Records) == 0 {
				return
			}
			if resp.NextCursor <= cursor {
				out.err(ctx, fmt.Errorf("pagination cursor did not advance past %d", cursor))
				return
			}
			cursor = resp.NextCursor
		}
	}()

	return results
}
