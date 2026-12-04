package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"github.com/samogod/samoscout/pkg/session"
)

type CrtName struct{}

func (c *CrtName) Name() string {
	return "crtname"
}

func (c *CrtName) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(c.Name(), domain, results)

		headers := map[string]string{"Accept": "application/json"}
		if s.Keys.CrtName != "" {
			headers["Authorization"] = "Bearer " + s.Keys.CrtName
		}

		body, err := fetch(ctx, s, http.MethodGet,
			"https://crt.name/v1/search?apex="+url.QueryEscape(domain)+"&format=json", nil, headers)
		if err != nil {
			out.err(ctx, err)
			return
		}

		var rows []struct {
			Sub string `json:"sub"`
		}
		if err := json.Unmarshal(body, &rows); err != nil {
			if !out.text(ctx, string(body)) {
				return
			}
			if out.count() == 0 {
				out.err(ctx, fmt.Errorf("failed to decode JSON: %w", err))
			}
			return
		}
		for _, r := range rows {
			if !out.host(ctx, r.Sub) {
				return
			}
		}
	}()

	return results
}
