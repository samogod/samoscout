package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"github.com/samogod/samoscout/pkg/session"
)

type Maltiverse struct{}

const (
	maltiversePageSize = 100
	maltiverseMaxPages = 2
)

func (m *Maltiverse) Name() string {
	return "maltiverse"
}

func (m *Maltiverse) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(m.Name(), domain, results)

		for page := 0; page < maltiverseMaxPages; page++ {
			q := url.Values{
				"query": {"hostname:*." + domain},
				"from":  {fmt.Sprint(page * maltiversePageSize)},
				"size":  {fmt.Sprint(maltiversePageSize)},
			}
			body, err := fetch(ctx, s, http.MethodGet, "https://api.maltiverse.com/search?"+q.Encode(), nil,
				map[string]string{"Accept": "application/json"})
			if err != nil {
				out.err(ctx, fmt.Errorf("page %d: %w", page+1, err))
				return
			}

			var resp struct {
				Hits struct {
					Hits []json.RawMessage `json:"hits"`
				} `json:"hits"`
			}
			if err := json.Unmarshal(body, &resp); err != nil {
				out.err(ctx, fmt.Errorf("failed to decode JSON: %w", err))
				return
			}

			before := out.count()
			if !out.text(ctx, string(body)) {
				return
			}

			if len(resp.Hits.Hits) < maltiversePageSize || out.count() == before {
				return
			}
		}
	}()

	return results
}
