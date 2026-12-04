package sources

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/samogod/samoscout/pkg/session"
)

type MerkleMap struct{}

const merklemapMaxPages = 50

type merklemapResponse struct {
	Count   int `json:"count"`
	Results []struct {
		Hostname          string `json:"hostname"`
		SubjectCommonName string `json:"subject_common_name"`
		FirstSeen         string `json:"first_seen"`
	} `json:"results"`
}

func (m *MerkleMap) Name() string {
	return "merklemap"
}

func (m *MerkleMap) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(m.Name(), domain, results)

		key := strings.TrimSpace(s.Keys.MerkleMap)
		if key == "" {
			out.err(ctx, fmt.Errorf("merklemap: API key not configured"))
			return
		}

		headers := map[string]string{
			"Accept":        "application/json",
			"User-Agent":    "samoscout",
			"Authorization": "Bearer " + key,
		}

		baseURL := "https://api.merklemap.com/v1/search?query=" + url.QueryEscape("*."+domain)
		total, processed := 0, 0
		for page := 0; page < merklemapMaxPages; page++ {
			var resp merklemapResponse
			if err := fetchJSON(ctx, s, http.MethodGet, baseURL+"&page="+strconv.Itoa(page), nil, headers, &resp); err != nil {
				out.err(ctx, fmt.Errorf("page %d: %w", page, err))
				return
			}
			if page == 0 {
				total = resp.Count
			}
			if len(resp.Results) == 0 {
				return
			}

			for _, r := range resp.Results {
				if !out.host(ctx, r.Hostname) {
					return
				}
				processed++
			}
			if processed >= total {
				return
			}
		}
	}()

	return results
}
