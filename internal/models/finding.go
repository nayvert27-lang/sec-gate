// Пакет models определяет единую схему уязвимостей, в которую каждый сканер
// sec-gate приводит свой вывод.
package models

import (
	"fmt"
	"sort"
	"strings"
)

// Severity — нормализованный уровень критичности.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

// AllSeverities перечисляет уровни от самого опасного к наименее опасному.
var AllSeverities = []Severity{
	SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo,
}

// Rank возвращает числовой вес (больше — опаснее). Неизвестные значения дают 0.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// Valid сообщает, является ли s одним из известных уровней критичности.
func (s Severity) Valid() bool { return s.Rank() > 0 }

// ParseSeverity превращает произвольный ввод (например, "high", "Moderate", "UNKNOWN")
// в Severity. Распространённые псевдонимы сторонних инструментов сопоставляются; неизвестный ввод — ошибка.
func ParseSeverity(raw string) (Severity, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return SeverityCritical, nil
	case "HIGH":
		return SeverityHigh, nil
	case "MEDIUM", "MODERATE":
		return SeverityMedium, nil
	case "LOW":
		return SeverityLow, nil
	case "INFO", "INFORMATIONAL", "UNKNOWN", "NEGLIGIBLE":
		return SeverityInfo, nil
	default:
		return "", fmt.Errorf("unknown severity %q (valid: critical, high, medium, low, info)", raw)
	}
}

// Category — класс проблемы, к которому относится находка.
type Category string

const (
	CategorySecret    Category = "SECRET"
	CategorySCA       Category = "SCA"
	CategorySAST      Category = "SAST"
	CategoryContainer Category = "CONTAINER"
)

// Названия инструментов, создающих находки.
const (
	ToolSecretScanner = "secret-scanner"
	ToolTrivy         = "trivy"
	ToolGosec         = "gosec"
	ToolSemgrep       = "semgrep"
)

// Finding — нормализованная запись об уязвимости, в которую преобразуют результаты все сканеры.
type Finding struct {
	ID            string   `json:"id"`                       // ID CVE или ID правила
	Tool          string   `json:"tool"`                     // secret-scanner, trivy, gosec, ...
	Category      Category `json:"category"`                 // SECRET, SCA, SAST, CONTAINER
	Severity      Severity `json:"severity"`                 // CRITICAL..INFO
	Title         string   `json:"title"`                    // краткое описание
	Description   string   `json:"description"`              // подробное объяснение
	FilePath      string   `json:"file_path"`                // файл или слой образа / цель
	LineNumber    int      `json:"line_number"`              // 0, если неприменимо
	CodeSnippet   string   `json:"code_snippet,omitempty"`   // необязательно; для секретов должен быть замаскирован
	AIRemediation string   `json:"ai_remediation,omitempty"` // необязательно; заполняется internal/ai
}

// Location выводит "path:line" (или просто "path", если строка неизвестна).
func (f Finding) Location() string {
	if f.LineNumber > 0 {
		return fmt.Sprintf("%s:%d", f.FilePath, f.LineNumber)
	}
	return f.FilePath
}

// ParseThreshold превращает список значений --fail-on (например, ["high","critical"]) в
// самый низкий уровень, при котором сборка должна падать. "high,critical" и "high"
// дают HIGH: контроль срабатывает на этом уровне и на любом выше.
// Пустой список возвращает ok=false: контроль отключён.
func ParseThreshold(values []string) (threshold Severity, ok bool, err error) {
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			if strings.TrimSpace(part) == "" {
				continue
			}
			sev, perr := ParseSeverity(part)
			if perr != nil {
				return "", false, perr
			}
			if !ok || sev.Rank() < threshold.Rank() {
				threshold, ok = sev, true
			}
		}
	}
	return threshold, ok, nil
}

// ExceedsThreshold сообщает, есть ли находка на уровне threshold или выше.
func ExceedsThreshold(findings []Finding, threshold Severity) bool {
	for _, f := range findings {
		if f.Severity.Rank() >= threshold.Rank() {
			return true
		}
	}
	return false
}

// Sort упорядочивает находки по критичности (по убыванию), затем по пути к файлу и строке.
func Sort(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.FilePath != b.FilePath {
			return a.FilePath < b.FilePath
		}
		return a.LineNumber < b.LineNumber
	})
}

// Summary хранит агрегированные счётчики для отчётов и полезной нагрузки вебхука.
type Summary struct {
	Total      int              `json:"total"`
	BySeverity map[Severity]int `json:"by_severity"`
	ByCategory map[Category]int `json:"by_category"`
}

// Summarize агрегирует находки в счётчики по критичности и категориям.
func Summarize(findings []Finding) Summary {
	s := Summary{
		Total:      len(findings),
		BySeverity: make(map[Severity]int, len(AllSeverities)),
		ByCategory: make(map[Category]int),
	}
	for _, sev := range AllSeverities {
		s.BySeverity[sev] = 0
	}
	for _, f := range findings {
		s.BySeverity[f.Severity]++
		s.ByCategory[f.Category]++
	}
	return s
}
