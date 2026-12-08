// Пакет cmd содержит дерево команд Cobra для sec-gate.
package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

// Коды возврата sec-gate.
const (
	ExitOK          = 0
	ExitGateFailed  = 1 // находки достигли порога --fail-on или превысили его
	ExitRuntimeFail = 2 // неверные флаги, ошибки ввода-вывода и т. п.
)

// ExitError сообщает, что процесс должен завершиться с определённым кодом без
// вывода общей строки «error:» (команда уже сама сообщила причину).
type ExitError struct {
	Code int
	Msg  string
}

func (e *ExitError) Error() string { return e.Msg }

// Version переопределяется при сборке через -ldflags "-X github.com/nayvert27-lang/sec-gate/cmd.Version=...".
var Version = "dev"

var rootCmd = &cobra.Command{
	Use:   "sec-gate",
	Short: "Shift-left security gate: secrets, SAST, SCA and container scanning in one CLI",
	Long: `sec-gate orchestrates secret detection and external scanners (trivy, gosec),
normalizes everything into one finding schema, enforces CI/CD quality gates
via exit codes, and can optionally ask an LLM to explain and fix findings.

Exit codes:
  0  no findings at or above the --fail-on threshold
  1  quality gate failed
  2  runtime or usage error`,
	Version:       Version,
	SilenceUsage:  true, // не выводить справку при ошибках выполнения
	SilenceErrors: true, // ошибки выводит сам main.go
}

// Execute запускает корневую команду.
func Execute() error {
	rootCmd.Version = Version
	rootCmd.SetVersionTemplate(fmt.Sprintf("sec-gate %s\n", Version))
	return rootCmd.Execute()
}
