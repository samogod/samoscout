package sources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/samogod/samoscout/pkg/session"
)

type HunterIO struct{}

const (
	hunterioPageSize = 100
	hunterioMaxPages = 10
)

type hunterioResponse struct {
	Data struct {
		Emails []json.RawMessage `json:"emails"`
	} `json:"data"`
	Meta struct {
		Results int `json:"results"`
	} `json:"meta"`
}

func (h *HunterIO) Name() string {
	return "hunterio"
}

func (h *HunterIO) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(h.Name(), domain, results)

		if s.Keys.HunterIO == "" {
			out.err(ctx, errors.New("hunterio: API key not configured"))
			return
		}

		get := func(paged bool, offset int) ([]byte, error) {
			q := url.Values{"domain": {domain}, "api_key": {s.Keys.HunterIO}}
			if paged {
				q.Set("limit", fmt.Sprint(hunterioPageSize))
				q.Set("offset", fmt.Sprint(offset))
			}
			return fetch(ctx, s, http.MethodGet, "https://api.hunter.io/v2/domain-search?"+q.Encode(), nil,
				map[string]string{"Accept": "application/json"})
		}

		for page := 0; page < hunterioMaxPages; page++ {
			offset := page * hunterioPageSize
			body, err := get(true, offset)
			var se *httpStatusError
			if err != nil && errors.As(err, &se) && se.Code == http.StatusBadRequest {
				if page > 0 {
					return
				}

				body, err = get(false, 0)
				if err == nil {
					out.text(ctx, string(body))
					return
				}
			}
			if err != nil {
				if errors.As(err, &se) && (se.Code == http.StatusUnauthorized || se.Code == http.StatusForbidden) {
					err = fmt.Errorf("invalid API key: %w", err)
				}
				out.err(ctx, fmt.Errorf("offset %d: %w", offset, err))
				return
			}

			var resp hunterioResponse
			if err := json.Unmarshal(body, &resp); err != nil {
				out.err(ctx, fmt.Errorf("failed to decode JSON: %w", err))
				return
			}
			if !out.text(ctx, string(body)) {
				return
			}
			if len(resp.Data.Emails) == 0 || (resp.Meta.Results > 0 && offset+hunterioPageSize >= resp.Meta.Results) {
				return
			}
		}
	}()

	return results
}
