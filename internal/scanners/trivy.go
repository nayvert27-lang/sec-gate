package scanners

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/example/sec-gate/internal/models"
)

// TrivyScanner wraps the `trivy` CLI for SCA (filesystem) and container image scanning.
type TrivyScanner struct {
	// Binary is the executable name or path (default "trivy").
	Binary string
}

// NewTrivy returns a TrivyScanner using `trivy` from $PATH.
func NewTrivy() *TrivyScanner { return &TrivyScanner{Binary: "trivy"} }

// ScanFS runs `trivy fs` and maps vulnerabilities to SCA findings.
// Only the vulnerability scanner is enabled: secrets are covered by sec-gate's
// own scanner and enabling both would report each secret twice.
func (t *TrivyScanner) ScanFS(ctx context.Context, path string) ([]models.Finding, error) {
	return t.run(ctx, models.CategorySCA,
		"fs", "--format", "json", "--quiet", "--scanners", "vuln", path)
}

// ScanImage runs `trivy image` and maps vulnerabilities to CONTAINER findings.
func (t *TrivyScanner) ScanImage(ctx context.Context, image string) ([]models.Finding, error) {
	return t.run(ctx, models.CategoryContainer,
		"image", "--format", "json", "--quiet", "--scanners", "vuln", image)
}

func (t *TrivyScanner) run(ctx context.Context, cat models.Category, args ...string) ([]models.Finding, error) {
	res, err := runTool(ctx, t.Binary, "", args...)
	if err != nil {
		return nil, err
	}
	// Trivy exits 0 even when vulnerabilities exist (no --exit-code), so any
	// non-zero status is a real failure (DB download, bad image, ...).
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("trivy exited with status %d: %s", res.ExitCode, lastLines(res.Stderr, 5))
	}
	return parseTrivy(res.Stdout, cat)
}

// ---- JSON mapping -------------------------------------------------------

type trivyReport struct {
	Results []struct {
		Target          string `json:"Target"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
			Title            string `json:"Title"`
			Description      string `json:"Description"`
			PrimaryURL       string `json:"PrimaryURL"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

// parseTrivy converts trivy's JSON report into normalized findings.
func parseTrivy(data []byte, cat models.Category) ([]models.Finding, error) {
	var rep trivyReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("parse trivy output: %w", err)
	}

	var out []models.Finding
	for _, r := range rep.Results {
		for _, v := range r.Vulnerabilities {
			sev, err := models.ParseSeverity(v.Severity)
			if err != nil {
				sev = models.SeverityInfo
			}
			title := v.Title
			if title == "" {
				title = fmt.Sprintf("%s in %s", v.VulnerabilityID, v.PkgName)
			}

			var desc strings.Builder
			desc.WriteString(strings.TrimSpace(v.Description))
			if desc.Len() > 0 {
				desc.WriteString("\n")
			}
			fmt.Fprintf(&desc, "Package: %s %s", v.PkgName, v.InstalledVersion)
			if v.FixedVersion != "" {
				fmt.Fprintf(&desc, " (fixed in %s)", v.FixedVersion)
			} else {
				desc.WriteString(" (no fix available)")
			}
			if v.PrimaryURL != "" {
				fmt.Fprintf(&desc, "\nRef: %s", v.PrimaryURL)
			}

			out = append(out, models.Finding{
				ID:          v.VulnerabilityID,
				Tool:        models.ToolTrivy,
				Category:    cat,
				Severity:    sev,
				Title:       title,
				Description: desc.String(),
				FilePath:    r.Target,
			})
		}
	}
	return out, nil
}
