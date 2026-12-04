package sources

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/samogod/samoscout/pkg/session"
)

type Reconeer struct{}

type reconeerResponse struct {
	Subdomains []struct {
		Subdomain string `json:"subdomain"`
	} `json:"subdomains"`
}

func (r *Reconeer) Name() string {
	return "reconeer"
}

func (r *Reconeer) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(r.Name(), domain, results)

		key := strings.TrimSpace(s.Keys.Reconeer)
		if key == "" {
			out.err(ctx, fmt.Errorf("reconeer: API key not configured"))
			return
		}

		var resp reconeerResponse
		err := fetchJSON(ctx, s, http.MethodGet, "https://www.reconeer.com/api/domain/"+url.PathEscape(domain), nil,
			map[string]string{"Accept": "application/json", "X-API-KEY": key}, &resp)
		if err != nil {
			out.err(ctx, err)
			return
		}

		for _, sub := range resp.Subdomains {
			if !out.host(ctx, sub.Subdomain) {
				return
			}
		}
	}()

	return results
}
