package reporter

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/nayvert27-lang/sec-gate/internal/models"
)

var severityColor = map[models.Severity]string{
	models.SeverityCritical: "\x1b[1;31m", // жирный красный
	models.SeverityHigh:     "\x1b[31m",   // красный
	models.SeverityMedium:   "\x1b[33m",   // жёлтый
	models.SeverityLow:      "\x1b[36m",   // голубой
	models.SeverityInfo:     "\x1b[2m",    // приглушённый
}

const colorReset = "\x1b[0m"

func renderConsole(w io.Writer, r Report, opts Options) error {
	paint := func(sev models.Severity, s string) string {
		if !opts.Color {
			return s
		}
		return severityColor[sev] + s + colorReset
	}

	fmt.Fprintf(w, "sec-gate %s scan: %s\n\n", sanitize(r.Target.Type, false), sanitize(r.Target.Value, false))

	// Итоговая строка: всегда показываем все уровни критичности, чтобы тренды было легко сравнивать.
	parts := make([]string, 0, len(models.AllSeverities))
	for _, sev := range models.AllSeverities {
		parts = append(parts, paint(sev, fmt.Sprintf("%s %d", sev, r.Summary.BySeverity[sev])))
	}
	fmt.Fprintf(w, "Total findings: %d\n%s\n", r.Summary.Total, strings.Join(parts, "  |  "))
	if len(r.Summary.ByCategory) > 0 {
		cats := make([]string, 0, len(r.Summary.ByCategory))
		for _, c := range sortedCategories(r.Summary.ByCategory) {
			cats = append(cats, fmt.Sprintf("%s %d", c.Name, c.Count))
		}
		fmt.Fprintf(w, "By category: %s\n", strings.Join(cats, ", "))
	}
	fmt.Fprintln(w)

	if r.Summary.Total == 0 {
		fmt.Fprintln(w, "No findings.")
	}

	for _, sev := range models.AllSeverities {
		var group []models.Finding
		for _, f := range r.Findings {
			if f.Severity == sev {
				group = append(group, f)
			}
		}
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(w, "%s\n", paint(sev, fmt.Sprintf("%s (%d)", sev, len(group))))
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "  ID\tTOOL\tLOCATION\tTITLE")
		for _, f := range group {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n",
				sanitize(truncate(f.ID, 40), false),
				sanitize(f.Tool, false),
				sanitize(truncate(f.Location(), 60), false),
				sanitize(truncate(f.Title, 80), false))
		}
		tw.Flush()
		for _, f := range group {
			if f.AIRemediation == "" {
				continue
			}
			fmt.Fprintf(w, "\n  AI remediation for %s (%s):\n", sanitize(f.ID, false), sanitize(f.Location(), false))
			for _, line := range strings.Split(strings.TrimSpace(sanitize(f.AIRemediation, true)), "\n") {
				fmt.Fprintf(w, "    %s\n", line)
			}
		}
		fmt.Fprintln(w)
	}

	if r.Gate != nil {
		if r.Gate.Failed {
			fmt.Fprintf(w, "Quality gate: FAILED (findings at or above %s)\n", r.Gate.Threshold)
		} else {
			fmt.Fprintf(w, "Quality gate: passed (threshold %s)\n", r.Gate.Threshold)
		}
	}
	return nil
}
