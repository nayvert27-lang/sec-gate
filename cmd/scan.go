package cmd

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/nayvert27-lang/sec-gate/internal/ai"
	"github.com/nayvert27-lang/sec-gate/internal/models"
	"github.com/nayvert27-lang/sec-gate/internal/reporter"
	"github.com/nayvert27-lang/sec-gate/internal/scanners"
)

// scanOptions содержит флаги, общие для всех подкоманд `scan`.
type scanOptions struct {
	failOn     []string
	output     string
	format     string
	webhookURL string
	aiExplain  bool

	requireTools bool

	// Вычисляется из исходных флагов в validate().
	threshold   models.Severity
	gateEnabled bool
}

var scanOpts scanOptions

// scanTimeout ограничивает время всех запусков внешних сканеров (trivy может скачивать свою базу).
const scanTimeout = 15 * time.Minute

var validFormats = []string{"console", "json", "markdown"}

func init() {
	rootCmd.AddCommand(scanCmd)
	scanCmd.AddCommand(scanFSCmd)
	scanCmd.AddCommand(scanImageCmd)

	// Постоянные флаги: доступны для `scan`, `scan fs` и `scan image`.
	pf := scanCmd.PersistentFlags()
	pf.StringSliceVar(&scanOpts.failOn, "fail-on", nil,
		"exit 1 if any finding is at or above this severity (e.g. --fail-on high,critical)")
	pf.StringVarP(&scanOpts.output, "output", "o", "",
		"write the report to this file instead of stdout")
	pf.StringVar(&scanOpts.format, "format", "console",
		"report format: console|json|markdown")
	pf.StringVar(&scanOpts.webhookURL, "webhook-url", "",
		"POST aggregated metrics (counts by severity and category) to this URL")
	pf.BoolVar(&scanOpts.requireTools, "require-tools", false,
		"fail (exit 2) if an external scanner binary (trivy, gosec) is missing instead of skipping it")
	pf.BoolVar(&scanOpts.aiExplain, "ai-explain", false,
		"ask an LLM to explain CRITICAL/HIGH findings and suggest fixes (needs LLM_API_URL and LLM_API_KEY)")
}

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Scan a filesystem path or container image",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return cmd.Help()
	},
}

var scanFSCmd = &cobra.Command{
	Use:   "fs <path>",
	Short: "Scan a directory: secrets + SAST (gosec) + SCA (trivy fs)",
	Args:  cobra.ExactArgs(1),
	PreRunE: func(cmd *cobra.Command, args []string) error {
		return scanOpts.validate()
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		return runScan(cmd, scanTarget{kind: targetFS, value: args[0]})
	},
}

var scanImageCmd = &cobra.Command{
	Use:   "image <image-name>",
	Short: "Scan a container image with trivy",
	Args:  cobra.ExactArgs(1),
	PreRunE: func(cmd *cobra.Command, args []string) error {
		return scanOpts.validate()
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		return runScan(cmd, scanTarget{kind: targetImage, value: args[0]})
	},
}

type targetKind string

const (
	targetFS    targetKind = "fs"
	targetImage targetKind = "image"
)

type scanTarget struct {
	kind  targetKind
	value string
}

// validate рано проверяет значения флагов, чтобы CI быстро падал с понятным сообщением.
func (o *scanOptions) validate() error {
	o.format = strings.ToLower(strings.TrimSpace(o.format))
	valid := false
	for _, f := range validFormats {
		if o.format == f {
			valid = true
			break
		}
	}
	if !valid {
		return fmt.Errorf("invalid --format %q (valid: %s)", o.format, strings.Join(validFormats, ", "))
	}

	th, ok, err := models.ParseThreshold(o.failOn)
	if err != nil {
		return fmt.Errorf("invalid --fail-on: %w", err)
	}
	o.threshold, o.gateEnabled = th, ok

	if o.webhookURL != "" {
		u, err := url.Parse(o.webhookURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("invalid --webhook-url %q (must be an http(s) URL)", o.webhookURL)
		}
	}
	return nil
}

// runScan — точка входа оркестрации. Шаг 1 только подключает флаги;
// сканеры, ИИ, отчёты и вебхук подключаются на следующих шагах.
func runScan(cmd *cobra.Command, target scanTarget) error {
	out := cmd.ErrOrStderr()
	fmt.Fprintf(out, "sec-gate: scanning %s %q (format=%s, ai-explain=%t)\n",
		target.kind, target.value, scanOpts.format, scanOpts.aiExplain)

	// Быстро падаем при отсутствии настройки LLM, не тратя минуты на сканирование.
	var advisor *ai.Advisor
	if scanOpts.aiExplain {
		var err error
		if advisor, err = ai.NewFromEnv(); err != nil {
			return err
		}
	}

	// Быстро падаем, до запуска медленных сканеров, если нет нужного инструмента.
	if scanOpts.requireTools {
		if err := checkRequiredTools(target); err != nil {
			return err
		}
	}

	ctx, cancel := context.WithTimeout(cmd.Context(), scanTimeout)
	defer cancel()

	var findings []models.Finding
	// add добавляет результаты сканера. Отсутствие внешнего инструмента только предупреждает
	// (по спецификации); любая другая ошибка прерывает работу, чтобы сломанное сканирование не прошло контроль.
	add := func(name string, fs []models.Finding, err error) error {
		switch {
		case err == nil:
			findings = append(findings, fs...)
		case errors.Is(err, scanners.ErrToolNotFound) && scanOpts.requireTools:
			return fmt.Errorf("%s: %w (required by --require-tools)", name, err)
		case errors.Is(err, scanners.ErrToolNotFound), errors.Is(err, scanners.ErrNoGoModule):
			fmt.Fprintf(out, "warning: skipping %s: %v\n", name, err)
		default:
			return fmt.Errorf("%s: %w", name, err)
		}
		return nil
	}

	trivy := scanners.NewTrivy()
	switch target.kind {
	case targetFS:
		secrets, err := scanners.NewSecretScanner().Scan(target.value)
		if err := add("secret scan", secrets, err); err != nil {
			return err
		}
		sast, err := scanners.NewGosec().Scan(ctx, target.value)
		if err := add("gosec (SAST)", sast, err); err != nil {
			return err
		}
		sca, err := trivy.ScanFS(ctx, target.value)
		if err := add("trivy (SCA)", sca, err); err != nil {
			return err
		}
	case targetImage:
		img, err := trivy.ScanImage(ctx, target.value)
		if err := add("trivy (image)", img, err); err != nil {
			return err
		}
	}
	models.Sort(findings)

	// Рекомендации ИИ — по возможности: сбои дают предупреждение, но не меняют результат контроля.
	if advisor != nil {
		n, err := advisor.Enrich(ctx, findings)
		fmt.Fprintf(out, "sec-gate: AI remediation added to %d finding(s)\n", n)
		if err != nil {
			fmt.Fprintf(out, "warning: AI remediation: %v\n", err)
		}
	}

	// Сначала вычисляем результат контроля, чтобы отчёт мог его показать.
	gateFailed := scanOpts.gateEnabled && models.ExceedsThreshold(findings, scanOpts.threshold)
	rep := reporter.NewReport(Version, string(target.kind), target.value, findings)
	if scanOpts.gateEnabled {
		rep.Gate = &reporter.Gate{Threshold: string(scanOpts.threshold), Failed: gateFailed}
	}

	if err := writeReport(cmd, rep); err != nil {
		return err
	}

	// Вебхук — метрики по возможности: при сбое предупреждаем и сохраняем результат контроля.
	if scanOpts.webhookURL != "" {
		if err := reporter.PostWebhook(ctx, scanOpts.webhookURL, reporter.NewWebhookPayload(rep)); err != nil {
			fmt.Fprintf(out, "warning: %v\n", err)
		}
	}

	if gateFailed {
		return &ExitError{
			Code: ExitGateFailed,
			Msg:  fmt.Sprintf("quality gate failed: findings at or above %s", scanOpts.threshold),
		}
	}
	return nil
}

// writeReport выводит отчёт в --output, а если он не задан — в stdout.
func writeReport(cmd *cobra.Command, rep reporter.Report) error {
	if scanOpts.output == "" {
		color := false
		if f, ok := cmd.OutOrStdout().(*os.File); ok && os.Getenv("NO_COLOR") == "" {
			if st, err := f.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
				color = true
			}
		}
		return reporter.Write(cmd.OutOrStdout(), scanOpts.format, rep, reporter.Options{Color: color})
	}

	f, err := os.Create(scanOpts.output)
	if err != nil {
		return fmt.Errorf("create report: %w", err)
	}
	if err := reporter.Write(f, scanOpts.format, rep, reporter.Options{}); err != nil {
		f.Close()
		return fmt.Errorf("write report: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "sec-gate: report written to %s\n", scanOpts.output)
	return nil
}

// checkRequiredTools проверяет внешние бинарные файлы, нужные для этого сканирования. gosec
// нужен только для Go-модуля (иначе он неприменим).
func checkRequiredTools(target scanTarget) error {
	need := []string{"trivy"}
	if target.kind == targetFS {
		if _, err := os.Stat(filepath.Join(target.value, "go.mod")); err == nil {
			need = append(need, "gosec")
		}
	}
	var missing []string
	for _, bin := range need {
		if _, err := exec.LookPath(bin); err != nil {
			missing = append(missing, bin)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("--require-tools: not found in PATH: %s", strings.Join(missing, ", "))
	}
	return nil
}
