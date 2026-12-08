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

	"github.com/nayvert27-lang/sec-gate/internal/models"
)

// WebhookPayload — JSON-тело, отправляемое POST-запросом на --webhook-url. Содержит
// только агрегированные метрики: без путей к файлам, фрагментов и деталей находок.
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

// NewWebhookPayload строит полезную нагрузку из Report.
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

// PostWebhook отправляет полезную нагрузку с таймаутом 10 с. Перенаправления не выполняются
// (редирект мог бы переправить POST на нежелательный хост). Ошибки никогда
// не содержат полный URL, так как URL вебхуков часто включают секретные токены.
func PostWebhook(ctx context.Context, rawURL string, payload WebhookPayload) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid webhook URL")
	}
	where := u.Scheme + "://" + u.Host // безопасно логировать: нет пути, запроса и данных пользователя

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
		return fmt.Errorf("webhook %s: request failed", where) // *url.Error вывел бы полный URL
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook %s: HTTP %d", where, resp.StatusCode)
	}
	return nil
}
