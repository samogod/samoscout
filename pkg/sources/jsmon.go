package sources

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/samogod/samoscout/pkg/session"
	"io"
	"net/http"
	"strings"
)

type JSMon struct{}

type subdomainsResponse struct {
	Subdomains []string `json:"subdomains"`
	Status     string   `json:"status"`
	Message    string   `json:"message"`
}

const (
	jsmonBaseURL = "https://api.jsmon.sh"
)

func (j *JSMon) Name() string {
	return "jsmon"
}

func (j *JSMon) Run(ctx context.Context, domain string, s *session.Session) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)

		if s.Keys.JSMon == "" {
			results <- Result{Source: j.Name(), Error: fmt.Errorf("JSMon API key not configured")}
			return
		}

		apiKeyParts := strings.Split(s.Keys.JSMon, ":")
		if len(apiKeyParts) != 2 {
			results <- Result{Source: j.Name(), Error: fmt.Errorf("JSMon API key format should be authToken:workspaceId")}
			return
		}

		authToken := apiKeyParts[0]
		wkspId := apiKeyParts[1]

		scanURL := fmt.Sprintf("%s/api/v2/subfinderScan2?wkspId=%s", jsmonBaseURL, wkspId)
		requestBody := fmt.Sprintf(`{"domain":"%s"}`, domain)

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, scanURL, bytes.NewReader([]byte(requestBody)))
		if err != nil {
			results <- Result{Source: j.Name(), Error: fmt.Errorf("failed to create request: %w", err)}
			return
		}

		req.Header.Set("X-Jsmon-Key", authToken)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36")

		resp, err := s.Client.Do(req)
		if err != nil {
			results <- Result{Source: j.Name(), Error: fmt.Errorf("API request failed: %w", err)}
			return
		}

		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			results <- Result{Source: j.Name(), Error: fmt.Errorf("API returned status %d: %s", resp.StatusCode, string(body))}
			return
		}

		var response subdomainsResponse
		if err := json.NewDecoder(resp.Body).Decode(&response); err != nil {
			resp.Body.Close()
			results <- Result{Source: j.Name(), Error: fmt.Errorf("failed to decode JSON: %w", err)}
			return
		}
		resp.Body.Close()

		if response.Status != "" && response.Status != "success" && response.Status != "ok" {
			results <- Result{Source: j.Name(), Error: fmt.Errorf("API status error: %s - %s", response.Status, response.Message)}
			return
		}

		seen := make(map[string]bool)
		for _, subdomain := range response.Subdomains {
			hostname := strings.TrimSpace(strings.ToLower(subdomain))
			if hostname == "" || seen[hostname] {
				continue
			}
			seen[hostname] = true

			select {
			case results <- Result{Source: j.Name(), Value: hostname, Type: "subdomain"}:
			case <-ctx.Done():
				return
			}
		}
	}()

	return results
}
