package scanners

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/nayvert27-lang/sec-gate/internal/models"
)

const trivyFixture = `{
  "SchemaVersion": 2,
  "Results": [
    {"Target": "go.mod", "Class": "lang-pkgs", "Type": "gomod",
     "Vulnerabilities": [
       {"VulnerabilityID": "CVE-2023-0001", "PkgName": "golang.org/x/net", "InstalledVersion": "0.1.0",
        "FixedVersion": "0.7.0", "Severity": "HIGH", "Title": "http2 DoS", "Description": "Bad things.",
        "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2023-0001"},
       {"VulnerabilityID": "CVE-2023-0002", "PkgName": "libfoo", "InstalledVersion": "1.0",
        "Severity": "UNKNOWN"}
     ]},
    {"Target": "empty", "Class": "os-pkgs"}
  ]
}`

func TestParseTrivy(t *testing.T) {
	got, err := parseTrivy([]byte(trivyFixture), models.CategorySCA)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 findings, got %d", len(got))
	}
	a, b := got[0], got[1]
	if a.ID != "CVE-2023-0001" || a.Severity != models.SeverityHigh || a.Category != models.CategorySCA ||
		a.Tool != models.ToolTrivy || a.FilePath != "go.mod" || a.Title != "http2 DoS" {
		t.Errorf("bad mapping: %+v", a)
	}
	if b.Severity != models.SeverityInfo || b.Title != "CVE-2023-0002 in libfoo" {
		t.Errorf("bad fallback mapping: %+v", b)
	}
	if _, err := parseTrivy([]byte("not json"), models.CategorySCA); err == nil {
		t.Error("expected parse error")
	}
	if got, err := parseTrivy([]byte(`{"Results":null}`), models.CategorySCA); err != nil || len(got) != 0 {
		t.Errorf("null results: %v %v", got, err)
	}
}

const gosecFixture = `{
  "Golang errors": {},
  "Issues": [
    {"severity": "MEDIUM", "confidence": "HIGH", "cwe": {"id": "327", "url": "https://cwe.mitre.org/data/definitions/327.html"},
     "rule_id": "G401", "details": "Use of weak cryptographic primitive", "file": "/work/proj/pkg/h.go",
     "code": "12: md5.New()\n", "line": "12-14", "column": "5"},
    {"severity": "HIGH", "confidence": "LOW", "cwe": {"id": "798", "url": "u"},
     "rule_id": "G101", "details": "Potential hardcoded credentials", "file": "/work/proj/main.go",
     "code": "5: pw := \"hunter2hunter2\"\n", "line": "5", "column": "1"}
  ]
}`

func TestParseGosec(t *testing.T) {
	got, err := parseGosec([]byte(gosecFixture), "/work/proj")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2, got %d", len(got))
	}
	a, b := got[0], got[1]
	if a.ID != "G401" || a.Severity != models.SeverityMedium || a.Category != models.CategorySAST ||
		a.FilePath != filepath.Join("pkg", "h.go") || a.LineNumber != 12 || a.CodeSnippet == "" {
		t.Errorf("bad mapping: %+v", a)
	}
	if b.ID != "G101" || b.CodeSnippet != "" {
		t.Errorf("G101 snippet must be dropped: %+v", b)
	}
}

func TestMissingToolIsGraceful(t *testing.T) {
	ctx := context.Background()
	_, err := (&TrivyScanner{Binary: "definitely-not-installed-xyz"}).ScanFS(ctx, ".")
	if !errors.Is(err, ErrToolNotFound) {
		t.Errorf("trivy: want ErrToolNotFound, got %v", err)
	}
	dir := t.TempDir()
	write(t, dir, "go.mod", "module x\n")
	_, err = (&GosecScanner{Binary: "definitely-not-installed-xyz"}).Scan(ctx, dir)
	if !errors.Is(err, ErrToolNotFound) {
		t.Errorf("gosec: want ErrToolNotFound, got %v", err)
	}
}

func TestGosecNeedsGoMod(t *testing.T) {
	_, err := NewGosec().Scan(context.Background(), t.TempDir())
	if !errors.Is(err, ErrNoGoModule) {
		t.Errorf("want ErrNoGoModule, got %v", err)
	}
}

// fakeTool записывает исполняемый shell-скрипт, который печатает stdout и завершается с кодом code.
func fakeTool(t *testing.T, stdout string, code int) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script fakes are unix-only")
	}
	dir := t.TempDir()
	data := filepath.Join(dir, "out.json")
	if err := os.WriteFile(data, []byte(stdout), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "fake")
	script := "#!/bin/sh\ncat '" + data + "'\nexit " + string(rune('0'+code)) + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestGosecExitCode1WithIssuesIsSuccess(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "go.mod", "module x\n")
	g := &GosecScanner{Binary: fakeTool(t, gosecFixture, 1)}
	got, err := g.Scan(context.Background(), dir)
	if err != nil || len(got) != 2 {
		t.Fatalf("got %d findings, err=%v", len(got), err)
	}
}

func TestGosecGarbageWithFailureIsError(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "go.mod", "module x\n")
	g := &GosecScanner{Binary: fakeTool(t, "boom", 2)}
	if _, err := g.Scan(context.Background(), dir); err == nil {
		t.Fatal("expected error")
	}
}

func TestTrivyNonZeroExitIsError(t *testing.T) {
	tr := &TrivyScanner{Binary: fakeTool(t, "", 1)}
	if _, err := tr.ScanImage(context.Background(), "alpine:3"); err == nil {
		t.Fatal("expected error")
	}
}

func TestTrivyFakeSuccess(t *testing.T) {
	tr := &TrivyScanner{Binary: fakeTool(t, trivyFixture, 0)}
	got, err := tr.ScanImage(context.Background(), "alpine:3")
	if err != nil || len(got) != 2 || got[0].Category != models.CategoryContainer {
		t.Fatalf("got %+v, err=%v", got, err)
	}
}
