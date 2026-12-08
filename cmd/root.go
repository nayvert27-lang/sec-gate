// Package cmd contains the Cobra command tree for sec-gate.
package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

// Exit codes used by sec-gate.
const (
	ExitOK          = 0
	ExitGateFailed  = 1 // findings met or exceeded the --fail-on threshold
	ExitRuntimeFail = 2 // bad flags, I/O errors, etc.
)

// ExitError signals that the process should exit with a specific code without
// printing a generic "error:" line (the command has already reported why).
type ExitError struct {
	Code int
	Msg  string
}

func (e *ExitError) Error() string { return e.Msg }

// Version is overridden at build time via -ldflags "-X github.com/example/sec-gate/cmd.Version=...".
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
	SilenceUsage:  true, // don't dump usage on runtime errors
	SilenceErrors: true, // main.go prints errors itself
}

// Execute runs the root command.
func Execute() error {
	rootCmd.Version = Version
	rootCmd.SetVersionTemplate(fmt.Sprintf("sec-gate %s\n", Version))
	return rootCmd.Execute()
}
