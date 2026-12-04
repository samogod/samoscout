package sources

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/samogod/samoscout/pkg/session"
)

type CIRCL struct{}

type circlRecord struct {
	RRName string          `json:"rrname"`
	RData  json.RawMessage `json:"rdata"`
}

func (c *CIRCL) Name() string {
	return "circl"
}

func (c *CIRCL) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(c.Name(), domain, results)

		if s.Keys.CIRCL == "" {
			out.err(ctx, errors.New("circl: API key not configured"))
			return
		}
		user, pass, ok := strings.Cut(s.Keys.CIRCL, ":")
		if !ok || user == "" || pass == "" {
			out.err(ctx, errors.New("circl: API key expects user:pass"))
			return
		}

		auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		body, err := fetch(ctx, s, http.MethodGet, "https://www.circl.lu/pdns/query/"+url.PathEscape(domain), nil,
			map[string]string{"Authorization": "Basic " + auth})
		if err != nil {
			var se *httpStatusError
			if errors.As(err, &se) && (se.Code == http.StatusUnauthorized || se.Code == http.StatusForbidden) {
				err = fmt.Errorf("invalid credentials: %w", err)
			}
			out.err(ctx, err)
			return
		}

		for _, line := range bytes.Split(body, []byte("\n")) {
			line = bytes.TrimSpace(line)
			if len(line) == 0 {
				continue
			}
			var rec circlRecord
			if json.Unmarshal(line, &rec) != nil {
				continue
			}

			if !out.host(ctx, rec.RRName) || !out.text(ctx, string(rec.RData)) {
				return
			}
		}
	}()

	return results
}
