package scanners

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/example/sec-gate/internal/models"
)

// ErrNoGoModule means the target has no go.mod, so gosec has nothing to analyze.
var ErrNoGoModule = errors.New("no go.mod found (gosec only analyzes Go modules)")

// GosecScanner wraps the `gosec` CLI for Go SAST.
type GosecScanner struct {
	// Binary is the executable name or path (default "gosec").
	Binary string
}

// NewGosec returns a GosecScanner using `gosec` from $PATH.
func NewGosec() *GosecScanner { return &GosecScanner{Binary: "gosec"} }

// Scan runs `gosec -fmt=json ./...` inside path and maps issues to SAST findings.
func (g *GosecScanner) Scan(ctx context.Context, path string) ([]models.Finding, error) {
	root, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		return nil, ErrNoGoModule
	}

	res, err := runTool(ctx, g.Binary, root, "-fmt=json", "-quiet", "./...")
	if err != nil {
		return nil, err
	}
	// gosec exits 1 when it reports issues, so judge success by whether stdout
	// is a valid report rather than by the exit code alone.
	findings, perr := parseGosec(res.Stdout, root)
	if perr != nil {
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("gosec exited with status %d: %s", res.ExitCode, lastLines(res.Stderr, 5))
		}
		return nil, perr
	}
	return findings, nil
}

// ---- JSON mapping -------------------------------------------------------

type gosecReport struct {
	Issues []struct {
		Severity   string `json:"severity"`
		Confidence string `json:"confidence"`
		CWE        struct {
			ID  string `json:"id"`
			URL string `json:"url"`
		} `json:"cwe"`
		RuleID  string `json:"rule_id"`
		Details string `json:"details"`
		File    string `json:"file"`
		Code    string `json:"code"`
		Line    string `json:"line"` // "12" or a range like "12-15"
	} `json:"Issues"`
}

// parseGosec converts gosec's JSON report into normalized findings. File paths
// are made relative to root.
func parseGosec(data []byte, root string) ([]models.Finding, error) {
	var rep gosecReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("parse gosec output: %w", err)
	}

	out := make([]models.Finding, 0, len(rep.Issues))
	for _, is := range rep.Issues {
		sev, err := models.ParseSeverity(is.Severity)
		if err != nil {
			sev = models.SeverityInfo
		}

		file := is.File
		if rel, err := filepath.Rel(root, file); err == nil && !strings.HasPrefix(rel, "..") {
			file = rel
		}

		// "12-15" -> 12
		lineStr, _, _ := strings.Cut(is.Line, "-")
		line, _ := strconv.Atoi(strings.TrimSpace(lineStr))

		desc := is.Details
		if is.Confidence != "" {
			desc += fmt.Sprintf(" (confidence: %s)", strings.ToLower(is.Confidence))
		}
		if is.CWE.ID != "" {
			desc += fmt.Sprintf("\nCWE-%s: %s", is.CWE.ID, is.CWE.URL)
		}

		snippet := strings.TrimSpace(is.Code)
		// G101 = hardcoded credentials: the snippet may contain the real secret
		// and gosec does not mask it, so never carry it forward.
		if is.RuleID == "G101" {
			snippet = ""
		}

		out = append(out, models.Finding{
			ID:          is.RuleID,
			Tool:        models.ToolGosec,
			Category:    models.CategorySAST,
			Severity:    sev,
			Title:       is.Details,
			Description: desc,
			FilePath:    file,
			LineNumber:  line,
			CodeSnippet: snippet,
		})
	}
	return out, nil
}
