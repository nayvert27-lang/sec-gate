package scanners

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nayvert27-lang/sec-gate/internal/models"
)

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func idsOf(fs []models.Finding) map[string]int {
	m := map[string]int{}
	for _, f := range fs {
		m[f.ID]++
	}
	return m
}

func TestSecretScanner_Rules(t *testing.T) {
	root := t.TempDir()
	// Фальшивые учётные данные собраны конкатенацией, чтобы сам этот файл не помечался сканерами.
	write(t, root, "app.env", strings.Join([]string{
		"AWS_KEY=AKIA" + "IOSFODNN7EXAMPLE",
		"GH=ghp_" + strings.Repeat("a1B2c3", 6),
		"TG=123456789:" + "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw1", // sec-gate:ignore
		"-----BEGIN RSA PRIVATE" + " KEY-----",
		"Authorization: Bearer " + "abcdefghij0123456789.token-value",
	}, "\n"))

	got, err := NewSecretScanner().Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	ids := idsOf(got)
	for _, want := range []string{
		"SECRET-AWS-ACCESS-KEY", "SECRET-GITHUB-TOKEN", "SECRET-TELEGRAM-BOT-TOKEN",
		"SECRET-PRIVATE-KEY", "SECRET-BEARER-TOKEN",
	} {
		if ids[want] == 0 {
			t.Errorf("missing finding %s; got %v", want, ids)
		}
	}
	for _, f := range got {
		if f.FilePath != "app.env" || f.LineNumber == 0 {
			t.Errorf("bad location: %+v", f)
		}
		if strings.Contains(f.CodeSnippet, "IOSFODNN7EXAMPLE") || strings.Contains(f.CodeSnippet, "a1B2c3a1B2c3") {
			t.Errorf("snippet leaks secret: %q", f.CodeSnippet)
		}
	}
}

func TestSecretScanner_Entropy(t *testing.T) {
	root := t.TempDir()
	write(t, root, "cfg.yaml", "api_key: \"x9Fk2LmQ8vZr4TpW7yBn3JdH6sAc1UeG\"\n") // sec-gate:ignore
	got, _ := NewSecretScanner().Scan(root)
	if idsOf(got)["SECRET-HIGH-ENTROPY"] != 1 {
		t.Fatalf("expected one entropy finding, got %+v", got)
	}
	if strings.Contains(got[0].CodeSnippet, "x9Fk2LmQ8vZr4TpW7yBn3JdH6sAc1UeG") { // sec-gate:ignore
		t.Errorf("snippet leaks secret: %q", got[0].CodeSnippet)
	}
}

func TestSecretScanner_NoFalsePositives(t *testing.T) {
	root := t.TempDir()
	write(t, root, "ok.go", strings.Join([]string{
		"const name = \"someVeryLongIdentifierNameWithoutDigits\"",
		"id := \"123e4567-e89b-12d3-a456-426614174000\"",
		"sha := \"da39a3ee5e6b4b0d3255bfef95601890afd80709\"",
		"path := \"/usr/local/lib/python3.11/site-packages/foo\"",
	}, "\n"))
	write(t, root, "go.sum", "github.com/x/y v1.0.0 h1:x9Fk2LmQ8vZr4TpW7yBn3JdH6sAc1UeG0000000000=\n") // sec-gate:ignore
	got, _ := NewSecretScanner().Scan(root)
	if len(got) != 0 {
		t.Fatalf("expected no findings, got %+v", got)
	}
}

func TestSecretScanner_SkipsAndIgnore(t *testing.T) {
	root := t.TempDir()
	key := "AKIA" + "IOSFODNN7EXAMPLE"
	write(t, root, ".git/config", key)
	write(t, root, "node_modules/x/a.js", key)
	write(t, root, "vendor/x/a.go", key)
	write(t, root, "bin.dat", "\x00\x01\x02"+key)
	write(t, root, "ignored.txt", key+" // sec-gate:ignore")
	write(t, root, "real.txt", key)

	got, _ := NewSecretScanner().Scan(root)
	if len(got) != 1 || got[0].FilePath != "real.txt" {
		t.Fatalf("expected only real.txt, got %+v", got)
	}
}

func TestShannonEntropy(t *testing.T) {
	if ShannonEntropy("aaaa") != 0 {
		t.Error("uniform string should have 0 entropy")
	}
	if h := ShannonEntropy("abcd"); h < 1.99 || h > 2.01 {
		t.Errorf("abcd entropy = %v, want 2", h)
	}
}

func TestMaskSecret(t *testing.T) {
	if MaskSecret("short") != "*****" {
		t.Error("short secrets must be fully masked")
	}
	if got := MaskSecret("AKIAIOSFODNN7EXAMPLE"); got != "AKIA********" { // sec-gate:ignore
		t.Errorf("got %q", got)
	}
}

func TestRedactSecrets(t *testing.T) {
	in := "key " + "AKIA" + "IOSFODNN7EXAMPLE and tok x9Fk2LmQ8vZr4TpW7yBn3JdH6sAc1UeG ok\n" + // sec-gate:ignore
		"-----BEGIN RSA PRIVATE" + " KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE" + " KEY-----"
	out := RedactSecrets(in)
	for _, leak := range []string{"IOSFODNN7EXAMPLE", "x9Fk2LmQ8vZr", "MIIEowIBAAKCAQEA"} {
		if strings.Contains(out, leak) {
			t.Errorf("%q leaked: %s", leak, out)
		}
	}
	if !strings.Contains(out, "ok") || RedactSecrets(out) != out {
		t.Errorf("must keep plain text and be idempotent: %q", out)
	}
}
