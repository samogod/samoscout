package sources

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/samogod/samoscout/pkg/session"
)

type THC struct{}

type thcRequest struct {
	Domain    string `json:"domain"`
	PageState string `json:"page_state"`
	Limit     int    `json:"limit"`
}

type thcResponse struct {
	Domains []struct {
		Domain string `json:"domain"`
	} `json:"domains"`
	NextPageState string `json:"next_page_state"`
}

const thcMaxPages = 50

func (t *THC) Name() string {
	return "thc"
}

func (t *THC) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(t.Name(), domain, results)

		pageState := ""
		for page := 0; page < thcMaxPages; page++ {
			body, err := json.Marshal(thcRequest{Domain: domain, PageState: pageState, Limit: 1000})
			if err != nil {
				out.err(ctx, err)
				return
			}

			var resp thcResponse
			err = fetchJSON(ctx, s, http.MethodPost, "https://ip.thc.org/api/v1/lookup/subdomains",
				bytes.NewReader(body), map[string]string{"Content-Type": "application/json"}, &resp)
			if err != nil {
				out.err(ctx, fmt.Errorf("page %d: %w", page+1, err))
				return
			}

			for _, d := range resp.Domains {
				if !out.host(ctx, d.Domain) {
					return
				}
			}

			if resp.NextPageState == "" || resp.NextPageState == pageState || len(resp.Domains) == 0 {
				return
			}
			pageState = resp.NextPageState
		}
	}()

	return results
}
