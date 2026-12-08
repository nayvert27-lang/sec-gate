// Пакет reporter формирует результаты сканирования (консоль, JSON, Markdown) и отправляет
// агрегированные метрики на вебхук.
package reporter

import (
	"bytes"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/nayvert27-lang/sec-gate/internal/models"
)

// Поддерживаемые форматы вывода.
const (
	FormatConsole  = "console"
	FormatJSON     = "json"
	FormatMarkdown = "markdown"
)

// Target описывает, что сканировалось.
type Target struct {
	Type  string `json:"type"` // "fs" или "image"
	Value string `json:"value"`
}

// Gate хранит настройки контроля качества и его результат.
type Gate struct {
	Threshold string `json:"threshold"` // самый низкий критичный уровень
	Failed    bool   `json:"failed"`
}

// Report — всё, что нужно рендерерам.
type Report struct {
	Version     string           `json:"version"`
	GeneratedAt time.Time        `json:"generated_at"`
	Target      Target           `json:"target"`
	Gate        *Gate            `json:"gate,omitempty"` // nil, если --fail-on не задан
	Summary     models.Summary   `json:"summary"`
	Findings    []models.Finding `json:"findings"`
}

// NewReport собирает Report. findings может быть nil.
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

// Options настраивает отрисовку.
type Options struct {
	Color bool // цвета ANSI (только консоль)
}

// Write выводит r в заданном формате в w. Отчёт строится в памяти и
// записывается один раз, поэтому ошибка отрисовки не оставит наполовину записанный файл.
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

// ---- общие вспомогательные функции ---------------------------------------

// sanitize заменяет управляющие символы пробелами. Текст находок берётся
// из сканируемых файлов и вывода сканеров, поэтому ему нельзя доверять: без этого специально
// созданный файл мог бы внедрить управляющие escape-последовательности терминала в логи CI.
// При keepLayout переводы строк и табуляции сохраняются (многострочный текст ИИ).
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

// topFiles возвращает до n файлов с наибольшим числом находок (при равенстве — по имени).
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

// sortedCategories возвращает счётчики категорий, самые большие первыми.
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
