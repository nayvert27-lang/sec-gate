package ai

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nayvert27-lang/sec-gate/internal/models"
)

const fakeAWS = "AKIA" + "IOSFODNN7EXAMPLE"

func newTestAdvisor(url string) *Advisor {
	return &Advisor{
		Endpoint: url, APIKey: "test-key", Model: "m",
		HTTPClient: http.DefaultClient, MaxFindings: 25, Concurrency: 2,
		backoff: time.Millisecond,
	}
}

func okHandler(reply string, seen *[]string, hits *atomic.Int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		*seen = append(*seen, string(b)) // тесты запускаются с Concurrency 1 там, где это важно
		if r.Header.Get("Authorization") != "Bearer test-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"role": "assistant", "content": reply}}},
		})
	}
}

func TestEnrich_OnlyCriticalHigh_AndMasksSecrets(t *testing.T) {
	var seen []string
	var hits atomic.Int32
	srv := httptest.NewServer(okHandler("Explanation. Fix: ```x```", &seen, &hits))
	defer srv.Close()

	adv := newTestAdvisor(srv.URL)
	adv.Concurrency = 1
	findings := []models.Finding{
		{ID: "SECRET-AWS-ACCESS-KEY", Tool: models.ToolSecretScanner, Category: models.CategorySecret,
			Severity: models.SeverityCritical, Title: "AWS key", FilePath: ".env", LineNumber: 1,
			// Незамаскированный секрет в свободном тексте всё равно должен быть скрыт перед отправкой.
			Description: "leaked " + fakeAWS, CodeSnippet: "KEY=" + fakeAWS},
		{ID: "G401", Severity: models.SeverityMedium, Title: "weak crypto"},
		{ID: "CVE-1", Severity: models.SeverityHigh, Title: "vuln"},
	}
	n, err := adv.Enrich(context.Background(), findings)
	if err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if findings[0].AIRemediation == "" || findings[2].AIRemediation == "" {
		t.Error("CRITICAL/HIGH must be enriched")
	}
	if findings[1].AIRemediation != "" {
		t.Error("MEDIUM must not be sent")
	}
	if hits.Load() != 2 {
		t.Errorf("want 2 requests, got %d", hits.Load())
	}
	for _, body := range seen {
		if strings.Contains(body, "IOSFODNN7EXAMPLE") {
			t.Fatalf("secret leaked into request: %s", body)
		}
	}
}

func TestEnrich_AuthFailureReportedWithoutKeyLeak(t *testing.T) {
	var seen []string
	var hits atomic.Int32
	srv := httptest.NewServer(okHandler("x", &seen, &hits))
	defer srv.Close()

	adv := newTestAdvisor(srv.URL)
	adv.APIKey = "wrong-key-123"
	adv.Concurrency = 1
	findings := []models.Finding{
		{ID: "A", Severity: models.SeverityHigh}, {ID: "B", Severity: models.SeverityHigh},
		{ID: "C", Severity: models.SeverityHigh},
	}
	n, err := adv.Enrich(context.Background(), findings)
	if n != 0 || err == nil {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if strings.Contains(err.Error(), "wrong-key-123") {
		t.Error("API key leaked in error")
	}
	if hits.Load() != 1 {
		t.Errorf("should stop after first 401, got %d requests", hits.Load())
	}
}

func TestComplete_RetriesOn500(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		io.WriteString(w, `{"choices":[{"message":{"content":"done"}}]}`)
	}))
	defer srv.Close()

	got, err := newTestAdvisor(srv.URL).complete(context.Background(), "p")
	if err != nil || got != "done" || calls.Load() != 3 {
		t.Fatalf("got=%q err=%v calls=%d", got, err, calls.Load())
	}
}

func TestEnrich_MaxFindingsCap(t *testing.T) {
	var seen []string
	var hits atomic.Int32
	srv := httptest.NewServer(okHandler("ok", &seen, &hits))
	defer srv.Close()

	adv := newTestAdvisor(srv.URL)
	adv.Concurrency, adv.MaxFindings = 1, 1
	findings := []models.Finding{
		{ID: "H", Severity: models.SeverityHigh}, {ID: "C", Severity: models.SeverityCritical},
	}
	n, err := adv.Enrich(context.Background(), findings)
	if n != 1 || err == nil || findings[1].AIRemediation == "" {
		t.Fatalf("critical must be prioritized: n=%d err=%v %+v", n, err, findings)
	}
}

func TestNormalizeEndpoint(t *testing.T) {
	ok := map[string]string{
		"https://api.openai.com/v1":                 "https://api.openai.com/v1/chat/completions",
		"https://api.openai.com/v1/":                "https://api.openai.com/v1/chat/completions",
		"https://h.example/v1/chat/completions":     "https://h.example/v1/chat/completions",
		"http://localhost:11434/v1":                 "http://localhost:11434/v1/chat/completions",
		"http://127.0.0.1:8080/v1/chat/completions": "http://127.0.0.1:8080/v1/chat/completions",
	}
	for in, want := range ok {
		got, err := normalizeEndpoint(in)
		if err != nil || got != want {
			t.Errorf("%s -> %q, %v (want %q)", in, got, err, want)
		}
	}
	for _, bad := range []string{"http://api.example.com/v1", "ftp://x", "not a url", ""} {
		if _, err := normalizeEndpoint(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestNewFromEnv_RequiresVars(t *testing.T) {
	t.Setenv("LLM_API_URL", "")
	t.Setenv("LLM_API_KEY", "")
	if _, err := NewFromEnv(); err == nil {
		t.Fatal("expected error")
	}
	t.Setenv("LLM_API_URL", "https://api.example.com/v1")
	t.Setenv("LLM_API_KEY", "k")
	a, err := NewFromEnv()
	if err != nil || a.Model != defaultModel {
		t.Fatalf("%+v %v", a, err)
	}
}
