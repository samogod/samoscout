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

type OtiLabs struct{}

const (
	otilabsHost = "domain-intelligence-api.p.rapidapi.com"

	otilabsMinTimeout = 60 * time.Second
)

func (o *OtiLabs) Name() string {
	return "otilabs"
}

func (o *OtiLabs) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(o.Name(), domain, results)

		if s.Keys.OtiLabs == "" {
			out.err(ctx, errors.New("otilabs: API key not configured"))
			return
		}

		sess := s
		if s.Client != nil && s.Client.Timeout > 0 && s.Client.Timeout < otilabsMinTimeout {
			client := *s.Client
			client.Timeout = otilabsMinTimeout
			copied := *s
			copied.Client = &client
			sess = &copied
		}

		u := fmt.Sprintf("https://%s/domain/%s/subdomains?wait=1", otilabsHost, url.PathEscape(domain))
		var resp struct {
			Subdomains []string `json:"subdomains"`
		}
		err := fetchJSON(ctx, sess, http.MethodGet, u, nil, map[string]string{
			"x-rapidapi-host": otilabsHost,
			"x-rapidapi-key":  s.Keys.OtiLabs,
		}, &resp)
		if err != nil {
			var se *httpStatusError
			if errors.As(err, &se) && (se.Code == http.StatusUnauthorized || se.Code == http.StatusForbidden) {
				err = fmt.Errorf("invalid or unsubscribed RapidAPI key: %w", err)
			}
			out.err(ctx, err)
			return
		}

		for _, h := range resp.Subdomains {
			if !out.host(ctx, h) {
				return
			}
		}
	}()

	return results
}
