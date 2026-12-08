package reporter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/example/sec-gate/internal/models"
)

// WebhookPayload is the JSON body POSTed to --webhook-url. It carries
// aggregate metrics only: no file paths, snippets or finding details.
type WebhookPayload struct {
	Tool        string         `json:"tool"`
	Version     string         `json:"version"`
	GeneratedAt time.Time      `json:"generated_at"`
	Target      Target         `json:"target"`
	Total       int            `json:"total"`
	BySeverity  map[string]int `json:"by_severity"`
	ByCategory  map[string]int `json:"by_category"`
	GateFailed  *bool          `json:"gate_failed,omitempty"`
}

// NewWebhookPayload derives the payload from a Report.
func NewWebhookPayload(r Report) WebhookPayload {
	p := WebhookPayload{
		Tool:        "sec-gate",
		Version:     r.Version,
		GeneratedAt: r.GeneratedAt,
		Target:      r.Target,
		Total:       r.Summary.Total,
		BySeverity:  make(map[string]int, len(models.AllSeverities)),
		ByCategory:  make(map[string]int, len(r.Summary.ByCategory)),
	}
	for _, sev := range models.AllSeverities {
		p.BySeverity[string(sev)] = r.Summary.BySeverity[sev]
	}
	for c, n := range r.Summary.ByCategory {
		p.ByCategory[string(c)] = n
	}
	if r.Gate != nil {
		failed := r.Gate.Failed
		p.GateFailed = &failed
	}
	return p
}

// PostWebhook sends the payload with a 10s timeout. Redirects are not followed
// (a redirect could bounce the POST to an unintended host). Errors never
// include the full URL, since webhook URLs commonly embed secret tokens.
func PostWebhook(ctx context.Context, rawURL string, payload WebhookPayload) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid webhook URL")
	}
	where := u.Scheme + "://" + u.Host // safe to log: no path/query/userinfo

	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("webhook %s: bad request", where)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "sec-gate/"+payload.Version)

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("webhook %s: %w", where, ctx.Err())
		}
		return fmt.Errorf("webhook %s: request failed", where) // *url.Error would echo the full URL
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook %s: HTTP %d", where, resp.StatusCode)
	}
	return nil
}
