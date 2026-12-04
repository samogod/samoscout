package sources

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/samogod/samoscout/pkg/session"
)

type LeakIX struct{}

type leakixSubdomain struct {
	Subdomain   string `json:"subdomain"`
	DistinctIPs int    `json:"distinct_ips"`
}

func (l *LeakIX) Name() string {
	return "leakix"
}

func (l *LeakIX) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(l.Name(), domain, results)

		key := strings.TrimSpace(s.Keys.LeakIX)
		if key == "" {
			out.err(ctx, fmt.Errorf("leakix: API key not configured"))
			return
		}

		var resp []leakixSubdomain
		err := fetchJSON(ctx, s, http.MethodGet, "https://leakix.net/api/subdomains/"+url.PathEscape(domain), nil,
			map[string]string{"Accept": "application/json", "api-key": key}, &resp)
		if err != nil {
			out.err(ctx, err)
			return
		}

		for _, r := range resp {
			if !out.host(ctx, r.Subdomain) {
				return
			}
		}
	}()

	return results
}
