package reporter

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nayvert27-lang/sec-gate/internal/models"
)

func sample() Report {
	r := NewReport("test", "fs", "./proj", []models.Finding{
		{ID: "SECRET-AWS-ACCESS-KEY", Tool: models.ToolSecretScanner, Category: models.CategorySecret,
			Severity: models.SeverityCritical, Title: "AWS key detected", FilePath: ".env", LineNumber: 3,
			AIRemediation: "Rotate it.\nFix:\n```bash\naws iam delete-access-key\n```"},
		{ID: "CVE-1", Tool: models.ToolTrivy, Category: models.CategorySCA, Severity: models.SeverityHigh,
			Title: "pipe | in <b>title</b>", FilePath: "go.mod"},
		{ID: "G401", Tool: models.ToolGosec, Category: models.CategorySAST, Severity: models.SeverityMedium,
			Title: "weak crypto", FilePath: "go.mod", LineNumber: 1},
	})
	r.Gate = &Gate{Threshold: "HIGH", Failed: true}
	return r
}

func render(t *testing.T, format string, r Report) string {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, format, r, Options{}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestMarkdown(t *testing.T) {
	out := render(t, FormatMarkdown, sample())
	for _, want := range []string{
		"# Security Report", "`fs ./proj`", "Quality gate FAILED", "| CRITICAL | 1 |",
		"## Top affected files", "| go.mod | 2 |", "## Findings", "## AI Remediation",
		"| CRITICAL | SECRET-AWS-ACCESS-KEY | secret-scanner | .env:3 | AWS key detected |",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// Недоверенный текст не должен ломать таблицу или внедрять HTML.
	if !strings.Contains(out, `pipe \| in &lt;b&gt;title&lt;/b&gt;`) {
		t.Errorf("cell not escaped:\n%s", out)
	}
	// Текст ИИ содержит ```, поэтому окружающее ограждение должно быть длиннее.
	if !strings.Contains(out, "````text\nRotate it.") {
		t.Errorf("fence not widened:\n%s", out)
	}
}

func TestMarkdownEmpty(t *testing.T) {
	out := render(t, FormatMarkdown, NewReport("t", "fs", ".", nil))
	if !strings.Contains(out, "No findings") || strings.Contains(out, "AI Remediation") {
		t.Errorf("unexpected empty report:\n%s", out)
	}
}

func TestJSON(t *testing.T) {
	var got Report
	if err := json.Unmarshal([]byte(render(t, FormatJSON, sample())), &got); err != nil {
		t.Fatal(err)
	}
	if got.Summary.Total != 3 || got.Gate == nil || !got.Gate.Failed || len(got.Findings) != 3 {
		t.Errorf("bad roundtrip: %+v", got)
	}
	empty := render(t, FormatJSON, NewReport("t", "fs", ".", nil))
	if !strings.Contains(empty, `"findings": []`) {
		t.Errorf("findings must be [] not null:\n%s", empty)
	}
}

func TestConsole(t *testing.T) {
	r := sample()
	r.Findings[0].Title = "evil\x1b[31m title" // попытка внедрения escape-последовательности терминала
	out := render(t, FormatConsole, r)
	if strings.Contains(out, "\x1b") {
		t.Errorf("escape sequence leaked:\n%q", out)
	}
	for _, want := range []string{"Total findings: 3", "CRITICAL (1)", "HIGH (1)", "MEDIUM (1)",
		"AI remediation for SECRET-AWS-ACCESS-KEY", "Quality gate: FAILED"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "LOW (") {
		t.Error("empty severity groups must be omitted")
	}

	var colored bytes.Buffer
	Write(&colored, FormatConsole, r, Options{Color: true})
	if !strings.Contains(colored.String(), "\x1b[") {
		t.Error("color option ignored")
	}
}

func TestUnknownFormat(t *testing.T) {
	if err := Write(&bytes.Buffer{}, "xml", sample(), Options{}); err == nil {
		t.Fatal("expected error")
	}
}

func TestWebhook(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("bad request: %s %s", r.Method, r.Header.Get("Content-Type"))
		}
		json.NewDecoder(r.Body).Decode(&got)
	}))
	defer srv.Close()

	if err := PostWebhook(context.Background(), srv.URL, NewWebhookPayload(sample())); err != nil {
		t.Fatal(err)
	}
	if got["total"].(float64) != 3 || got["gate_failed"] != true {
		t.Errorf("payload: %v", got)
	}
	if got["by_severity"].(map[string]any)["CRITICAL"].(float64) != 1 {
		t.Errorf("by_severity: %v", got["by_severity"])
	}
	// Только метрики: никаких деталей находок быть не должно.
	raw, _ := json.Marshal(got)
	for _, leak := range []string{".env", "AWS key", "findings"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("payload leaks %q: %s", leak, raw)
		}
	}
}

func TestWebhookErrorsHideURLSecrets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	err := PostWebhook(context.Background(), srv.URL+"/hooks/SECRET-TOKEN?key=abc", NewWebhookPayload(sample()))
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("err=%v", err)
	}
	if strings.Contains(err.Error(), "SECRET-TOKEN") || strings.Contains(err.Error(), "abc") {
		t.Errorf("error leaks URL path/query: %v", err)
	}

	err = PostWebhook(context.Background(), "http://127.0.0.1:1/hooks/SECRET-TOKEN", NewWebhookPayload(sample()))
	if err == nil || strings.Contains(err.Error(), "SECRET-TOKEN") {
		t.Errorf("connection error must hide path: %v", err)
	}
}

func TestWebhookDoesNotFollowRedirects(t *testing.T) {
	var hit bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()

	if err := PostWebhook(context.Background(), redir.URL, NewWebhookPayload(sample())); err == nil {
		t.Error("3xx should be reported as failure")
	}
	if hit {
		t.Error("redirect was followed")
	}
}
