package scanners

import (
	"bufio"
	"bytes"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/nayvert27-lang/sec-gate/internal/models"
)

// secretRule — детектор на регулярных выражениях.
type secretRule struct {
	ID       string
	Title    string
	Severity models.Severity
	Re       *regexp.Regexp
	// Group — группа захвата со значением секрета (0 = всё совпадение).
	Group int
}

var secretRules = []secretRule{
	{ID: "SECRET-AWS-ACCESS-KEY", Title: "AWS access key ID", Severity: models.SeverityCritical,
		Re: regexp.MustCompile(`\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b`), Group: 1},
	{ID: "SECRET-AWS-SECRET-KEY", Title: "AWS secret access key", Severity: models.SeverityCritical,
		Re: regexp.MustCompile(`(?i)aws_?secret_?(?:access_?)?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})\b`), Group: 1},
	{ID: "SECRET-GITHUB-TOKEN", Title: "GitHub token", Severity: models.SeverityCritical,
		Re: regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})\b`), Group: 1},
	{ID: "SECRET-TELEGRAM-BOT-TOKEN", Title: "Telegram bot token", Severity: models.SeverityHigh,
		Re: regexp.MustCompile(`\b(\d{8,10}:[A-Za-z0-9_-]{35})\b`), Group: 1},
	{ID: "SECRET-PRIVATE-KEY", Title: "Private key block", Severity: models.SeverityCritical,
		Re: regexp.MustCompile(`(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)`), Group: 1},
	{ID: "SECRET-BEARER-TOKEN", Title: "Bearer token", Severity: models.SeverityHigh,
		Re: regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9\-._~+/]{20,}=*)`), Group: 1},
}

var (
	// Кандидаты в токены для анализа энтропии. «/» исключён, чтобы пути к файлам и
	// URL распадались на короткие фрагменты с низкой энтропией.
	entropyTokenRe = regexp.MustCompile(`[A-Za-z0-9+_=\-]{20,}`)
	uuidRe         = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// Каталоги, в которые никогда не заходим.
var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true}

// Файлы, полные легитимных хешей; энтропийное сканирование для них — чистый шум.
var skipFiles = map[string]bool{
	"go.sum": true, "package-lock.json": true, "yarn.lock": true,
	"pnpm-lock.yaml": true, "Cargo.lock": true, "poetry.lock": true, "composer.lock": true,
}

// ignoreMarker в строке подавляет находки для этой строки.
const ignoreMarker = "sec-gate:ignore"

// SecretScanner обходит дерево каталогов в поисках захардкоженных секретов.
type SecretScanner struct {
	// MaxFileSize пропускает файлы больше этого числа байт (по умолчанию 1 МиБ).
	MaxFileSize int64
	// EntropyThreshold — минимальная энтропия Шеннона (бит/символ), при которой токен
	// считается общим секретом (по умолчанию 4.5).
	EntropyThreshold float64
	// DisableEntropy отключает энтропийную эвристику (остаются только правила на регулярных выражениях).
	DisableEntropy bool
}

// NewSecretScanner возвращает сканер с разумными значениями по умолчанию.
func NewSecretScanner() *SecretScanner {
	return &SecretScanner{MaxFileSize: 1 << 20, EntropyThreshold: 4.5}
}

// Scan обходит root и возвращает нормализованные находки. Нечитаемые файлы
// пропускаются, а не прерывают сканирование; нечитаемый root — ошибка.
func (s *SecretScanner) Scan(root string) ([]models.Finding, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("secret scan: %w", err)
	}
	if !info.IsDir() {
		return s.scanFile(root, filepath.Base(root))
	}

	var findings []models.Finding
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if path == root {
				return walkErr
			}
			return nil // пропускаем нечитаемые элементы
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || skipFiles[d.Name()] {
			return nil // символические ссылки, сокеты, lock-файлы, ...
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			rel = path
		}
		fl, _ := s.scanFile(path, rel)
		findings = append(findings, fl...)
		return nil
	})
	if err != nil {
		return findings, fmt.Errorf("secret scan: %w", err)
	}
	models.Sort(findings)
	return findings, nil
}

func (s *SecretScanner) scanFile(path, display string) ([]models.Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if st, err := f.Stat(); err != nil || (s.MaxFileSize > 0 && st.Size() > s.MaxFileSize) {
		return nil, err
	}

	// Определение бинарных файлов: байт NUL в первых 8 КиБ.
	head := make([]byte, 8192)
	n, _ := f.Read(head)
	if bytes.IndexByte(head[:n], 0) >= 0 {
		return nil, nil
	}
	if _, err := f.Seek(0, 0); err != nil {
		return nil, err
	}

	var findings []models.Finding
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if strings.Contains(line, ignoreMarker) {
			continue
		}
		findings = append(findings, s.scanLine(line, display, lineNo)...)
	}
	// bufio.ErrTooLong и т. п.: оставляем то, что уже нашли.
	return findings, nil
}

type span struct{ start, end int }

func (s *SecretScanner) scanLine(line, file string, lineNo int) []models.Finding {
	var out []models.Finding
	var covered []span

	for _, r := range secretRules {
		for _, m := range r.Re.FindAllStringSubmatchIndex(line, -1) {
			a, b := m[0], m[1]
			if r.Group > 0 && len(m) > 2*r.Group+1 && m[2*r.Group] >= 0 {
				a, b = m[2*r.Group], m[2*r.Group+1]
			}
			covered = append(covered, span{a, b})
			out = append(out, models.Finding{
				ID:          r.ID,
				Tool:        models.ToolSecretScanner,
				Category:    models.CategorySecret,
				Severity:    r.Severity,
				Title:       r.Title + " detected",
				Description: fmt.Sprintf("A hardcoded %s was found. Rotate it and load it from a secret manager or environment variable.", strings.ToLower(r.Title)),
				FilePath:    file,
				LineNumber:  lineNo,
				CodeSnippet: maskedSnippet(line, a, b),
			})
		}
	}

	if s.DisableEntropy {
		return out
	}
	for _, m := range entropyTokenRe.FindAllStringIndex(line, -1) {
		a, b := m[0], m[1]
		if overlaps(covered, a, b) {
			continue
		}
		tok := line[a:b]
		if !looksLikeSecret(tok, s.EntropyThreshold) {
			continue
		}
		out = append(out, models.Finding{
			ID:          "SECRET-HIGH-ENTROPY",
			Tool:        models.ToolSecretScanner,
			Category:    models.CategorySecret,
			Severity:    models.SeverityMedium,
			Title:       "High-entropy string (possible API key)",
			Description: fmt.Sprintf("A %d-character string with Shannon entropy %.2f bits/char looks like a generated credential. Verify and rotate if it is one.", len(tok), ShannonEntropy(tok)),
			FilePath:    file,
			LineNumber:  lineNo,
			CodeSnippet: maskedSnippet(line, a, b),
		})
	}
	return out
}

func overlaps(spans []span, a, b int) bool {
	for _, sp := range spans {
		if a < sp.end && sp.start < b {
			return true
		}
	}
	return false
}

// looksLikeSecret применяет энтропийную эвристику и фильтры шума.
func looksLikeSecret(tok string, threshold float64) bool {
	if uuidRe.MatchString(tok) {
		return false
	}
	var hasLetter, hasDigit bool
	for _, c := range tok {
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			hasLetter = true
		}
	}
	// Настоящие ключи смешивают буквы и цифры; это отсекает длинные идентификаторы и слова.
	if !hasLetter || !hasDigit {
		return false
	}
	return ShannonEntropy(tok) >= threshold
}

// ShannonEntropy возвращает энтропию s в битах на символ.
func ShannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	freq := make(map[rune]int)
	total := 0
	for _, c := range s {
		freq[c]++
		total++
	}
	var h float64
	for _, n := range freq {
		p := float64(n) / float64(total)
		h -= p * math.Log2(p)
	}
	return h
}

// MaskSecret скрывает всё, кроме первых 4 символов секрета.
// Значения длиной 8 символов и меньше маскируются полностью.
func MaskSecret(v string) string {
	if len(v) <= 8 {
		return strings.Repeat("*", len(v))
	}
	return v[:4] + strings.Repeat("*", 8)
}

// maskedSnippet возвращает строку с замаскированным line[a:b], обрезанную вокруг
// совпадения, чтобы минифицированные файлы не давали огромных фрагментов.
func maskedSnippet(line string, a, b int) string {
	masked := line[:a] + MaskSecret(line[a:b]) + line[b:]
	masked = strings.TrimSpace(masked)
	const max = 200
	if len(masked) > max {
		masked = masked[:max] + "…"
	}
	return masked
}

var pemBlockRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`)

// RedactSecrets маскирует любое похожее на секрет значение (правила на регулярных выражениях, блоки
// приватных ключей PEM, токены с высокой энтропией) в свободном тексте. Применяйте к чему угодно, что покидает
// машину, например к промптам LLM. Операция идемпотентна: уже замаскированные значения остаются замаскированными.
func RedactSecrets(text string) string {
	text = pemBlockRe.ReplaceAllString(text, "[REDACTED PRIVATE KEY]")

	var spans []span
	for _, r := range secretRules {
		for _, m := range r.Re.FindAllStringSubmatchIndex(text, -1) {
			a, b := m[0], m[1]
			if r.Group > 0 && len(m) > 2*r.Group+1 && m[2*r.Group] >= 0 {
				a, b = m[2*r.Group], m[2*r.Group+1]
			}
			spans = append(spans, span{a, b})
		}
	}
	for _, m := range entropyTokenRe.FindAllStringIndex(text, -1) {
		if !overlaps(spans, m[0], m[1]) && looksLikeSecret(text[m[0]:m[1]], 4.5) {
			spans = append(spans, span{m[0], m[1]})
		}
	}
	if len(spans) == 0 {
		return text
	}

	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	var sb strings.Builder
	pos := 0
	for _, sp := range spans {
		if sp.start < pos { // пересекается с уже замаскированным диапазоном
			continue
		}
		sb.WriteString(text[pos:sp.start])
		sb.WriteString(MaskSecret(text[sp.start:sp.end]))
		pos = sp.end
	}
	sb.WriteString(text[pos:])
	return sb.String()
}
