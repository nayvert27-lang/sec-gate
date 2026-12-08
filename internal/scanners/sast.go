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

	"github.com/nayvert27-lang/sec-gate/internal/models"
)

// ErrNoGoModule означает, что в цели нет go.mod, поэтому gosec нечего анализировать.
var ErrNoGoModule = errors.New("no go.mod found (gosec only analyzes Go modules)")

// GosecScanner оборачивает CLI `gosec` для SAST по Go.
type GosecScanner struct {
	// Binary — имя исполняемого файла или путь (по умолчанию "gosec").
	Binary string
}

// NewGosec возвращает GosecScanner, использующий `gosec` из $PATH.
func NewGosec() *GosecScanner { return &GosecScanner{Binary: "gosec"} }

// Scan запускает `gosec -fmt=json ./...` в path и преобразует замечания в находки SAST.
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
	// gosec завершается с кодом 1, когда находит проблемы, поэтому успех определяем по тому,
	// является ли stdout корректным отчётом, а не только по коду возврата.
	findings, perr := parseGosec(res.Stdout, root)
	if perr != nil {
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("gosec exited with status %d: %s", res.ExitCode, lastLines(res.Stderr, 5))
		}
		return nil, perr
	}
	return findings, nil
}

// ---- сопоставление JSON ------------------------------------------------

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
		Line    string `json:"line"` // "12" или диапазон вида "12-15"
	} `json:"Issues"`
}

// parseGosec преобразует JSON-отчёт gosec в нормализованные находки. Пути к файлам
// делаются относительными к root.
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
		// G101 = захардкоженные учётные данные: фрагмент может содержать настоящий секрет,
		// а gosec его не маскирует, поэтому никогда не переносим его дальше.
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
