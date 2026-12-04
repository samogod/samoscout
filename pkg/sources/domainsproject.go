package sources

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/samogod/samoscout/pkg/session"
)

type DomainsProject struct{}

type domainsprojectResponse struct {
	Domains []string `json:"domains"`
	Error   string   `json:"error"`
}

func (d *DomainsProject) Name() string {
	return "domainsproject"
}

func (d *DomainsProject) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(d.Name(), domain, results)

		raw := strings.TrimSpace(s.Keys.DomainsProject)
		if raw == "" {
			out.err(ctx, fmt.Errorf("domainsproject: API key not configured"))
			return
		}

		user, pass, _ := strings.Cut(raw, ":")
		user, pass = strings.TrimSpace(user), strings.TrimSpace(pass)
		if user == "" || pass == "" {
			out.err(ctx, fmt.Errorf("domainsproject: API key must be in username:password format"))
			return
		}

		headers := map[string]string{
			"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)),
		}
		var resp domainsprojectResponse
		err := fetchJSON(ctx, s, http.MethodGet, "https://api.domainsproject.org/api/tld/search?domain="+url.QueryEscape(domain),
			nil, headers, &resp)
		if err != nil {
			out.err(ctx, err)
			return
		}
		if resp.Error != "" {
			out.err(ctx, fmt.Errorf("API error: %s", resp.Error))
			return
		}

		for _, sub := range resp.Domains {
			if strings.HasPrefix(sub, ".") {
				continue
			}
			if !out.host(ctx, sub) {
				return
			}
		}
	}()

	return results
}
