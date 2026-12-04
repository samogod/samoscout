package sources

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/samogod/samoscout/pkg/session"
)

type SubdomainRadar struct{}

const (
	subdomainradarBaseURL  = "https://api.subdomainradar.io"
	subdomainradarGroup    = "fast"
	subdomainradarInterval = 5 * time.Second
	subdomainradarMaxWait  = 3 * time.Minute
	subdomainradarMaxPolls = int(subdomainradarMaxWait / subdomainradarInterval)
)

type subdomainradarGroupInfo struct {
	Name        string `json:"name"`
	Enumerators []struct {
		DisplayName string `json:"display_name"`
	} `json:"enumerators"`
}

type subdomainradarTask struct {
	Status     string `json:"status"`
	Subdomains []struct {
		Subdomain string `json:"subdomain"`
	} `json:"subdomains"`
}

func (r *SubdomainRadar) Name() string {
	return "subdomainradar"
}

func (r *SubdomainRadar) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)
		out := newEmitter(r.Name(), domain, results)

		if s.Keys.SubdomainRadar == "" {
			out.err(ctx, errors.New("subdomainradar: API key not configured"))
			return
		}
		headers := func() map[string]string {
			return map[string]string{"Authorization": "Bearer " + s.Keys.SubdomainRadar}
		}

		var groups []subdomainradarGroupInfo
		if err := fetchJSON(ctx, s, http.MethodGet, subdomainradarBaseURL+"/enumerators/groups", nil, headers(), &groups); err != nil {
			out.err(ctx, fmt.Errorf("enumerators: %w", subdomainradarAuthErr(err)))
			return
		}
		var enumerators []string
		for _, g := range groups {
			if strings.ToLower(strings.TrimSpace(g.Name)) != subdomainradarGroup {
				continue
			}
			for _, e := range g.Enumerators {
				if e.DisplayName != "" {
					enumerators = append(enumerators, e.DisplayName)
				}
			}
		}
		if len(enumerators) == 0 {
			out.err(ctx, fmt.Errorf("no enumerators found for group %q", subdomainradarGroup))
			return
		}

		body, err := json.Marshal(map[string]interface{}{"domains": []string{domain}, "enumerators": enumerators})
		if err != nil {
			out.err(ctx, err)
			return
		}
		h := headers()
		h["Content-Type"] = "application/json"
		var started struct {
			Tasks map[string]string `json:"tasks"`
		}
		if err := fetchJSON(ctx, s, http.MethodPost, subdomainradarBaseURL+"/enumerate", bytes.NewReader(body), h, &started); err != nil {
			out.err(ctx, fmt.Errorf("enumerate: %w", subdomainradarAuthErr(err)))
			return
		}
		taskID := started.Tasks[domain]
		if taskID == "" {
			out.err(ctx, fmt.Errorf("failed to start enumeration for %s", domain))
			return
		}

		taskURL := subdomainradarBaseURL + "/tasks/" + url.PathEscape(taskID)
		deadline := time.Now().Add(subdomainradarMaxWait)
		timer := time.NewTimer(subdomainradarInterval)
		defer timer.Stop()
		var lastErr error
		for poll := 0; poll < subdomainradarMaxPolls && time.Now().Before(deadline); poll++ {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}

			var task subdomainradarTask
			if err := fetchJSON(ctx, s, http.MethodGet, taskURL, nil, headers(), &task); err != nil {
				var se *httpStatusError
				if errors.As(err, &se) && (se.Code == http.StatusUnauthorized || se.Code == http.StatusForbidden) {
					out.err(ctx, fmt.Errorf("task %s: %w", taskID, subdomainradarAuthErr(err)))
					return
				}

				lastErr = err
			} else if strings.EqualFold(task.Status, "completed") {
				for _, sd := range task.Subdomains {
					if !out.host(ctx, sd.Subdomain) {
						return
					}
				}
				return
			}
			timer.Reset(subdomainradarInterval)
		}

		err = fmt.Errorf("task %s did not complete within %s", taskID, subdomainradarMaxWait)
		if lastErr != nil {
			err = fmt.Errorf("%w (last error: %v)", err, lastErr)
		}
		out.err(ctx, err)
	}()

	return results
}

func subdomainradarAuthErr(err error) error {
	var se *httpStatusError
	if errors.As(err, &se) && (se.Code == http.StatusUnauthorized || se.Code == http.StatusForbidden) {
		return fmt.Errorf("invalid API key: %w", err)
	}
	return err
}
