// Package reporter renders scan results (console, JSON, Markdown) and posts
// aggregated metrics to a webhook.
package reporter

import (
	"bytes"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/example/sec-gate/internal/models"
)

// Supported output formats.
const (
	FormatConsole  = "console"
	FormatJSON     = "json"
	FormatMarkdown = "markdown"
)

// Target describes what was scanned.
type Target struct {
	Type  string `json:"type"` // "fs" or "image"
	Value string `json:"value"`
}

// Gate records the quality-gate configuration and outcome.
type Gate struct {
	Threshold string `json:"threshold"` // lowest failing severity
	Failed    bool   `json:"failed"`
}

// Report is everything a renderer needs.
type Report struct {
	Version     string           `json:"version"`
	GeneratedAt time.Time        `json:"generated_at"`
	Target      Target           `json:"target"`
	Gate        *Gate            `json:"gate,omitempty"` // nil when --fail-on is not set
	Summary     models.Summary   `json:"summary"`
	Findings    []models.Finding `json:"findings"`
}

// NewReport assembles a Report. findings may be nil.
func NewReport(version, targetType, targetValue string, findings []models.Finding) Report {
	if findings == nil {
		findings = []models.Finding{}
	}
	return Report{
		Version:     version,
		GeneratedAt: time.Now().UTC(),
		Target:      Target{Type: targetType, Value: targetValue},
		Summary:     models.Summarize(findings),
		Findings:    findings,
	}
}

// Options tweak rendering.
type Options struct {
	Color bool // ANSI colors (console only)
}

// Write renders r in the given format to w. The report is built in memory and
// written once, so a rendering error never leaves a half-written file.
func Write(w io.Writer, format string, r Report, opts Options) error {
	var buf bytes.Buffer
	var err error
	switch format {
	case FormatConsole:
		err = renderConsole(&buf, r, opts)
	case FormatJSON:
		err = renderJSON(&buf, r)
	case FormatMarkdown:
		err = renderMarkdown(&buf, r)
	default:
		return fmt.Errorf("unknown report format %q", format)
	}
	if err != nil {
		return err
	}
	_, err = w.Write(buf.Bytes())
	return err
}

// ---- shared helpers -------------------------------------------------------

// sanitize replaces control characters with spaces. Finding text originates
// from scanned files and scanner output, so it is untrusted: without this a
// crafted file could inject terminal escape sequences into CI logs.
// With keepLayout, newlines and tabs survive (multi-line AI text).
func sanitize(s string, keepLayout bool) string {
	return strings.Map(func(r rune) rune {
		if keepLayout && (r == '\n' || r == '\t') {
			return r
		}
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

func truncate(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

type fileCount struct {
	File  string
	Count int
}

// topFiles returns up to n files with the most findings (ties broken by name).
func topFiles(findings []models.Finding, n int) []fileCount {
	counts := map[string]int{}
	for _, f := range findings {
		if f.FilePath != "" {
			counts[f.FilePath]++
		}
	}
	out := make([]fileCount, 0, len(counts))
	for f, c := range counts {
		out = append(out, fileCount{f, c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].File < out[j].File
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// sortedCategories returns category counts, largest first.
func sortedCategories(m map[models.Category]int) []struct {
	Name  models.Category
	Count int
} {
	out := make([]struct {
		Name  models.Category
		Count int
	}, 0, len(m))
	for k, v := range m {
		out = append(out, struct {
			Name  models.Category
			Count int
		}{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	return out
}
