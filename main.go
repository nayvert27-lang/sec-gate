package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/example/sec-gate/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		var exitErr *cmd.ExitError
		if errors.As(err, &exitErr) {
			fmt.Fprintln(os.Stderr, exitErr.Msg)
			os.Exit(exitErr.Code)
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2) // runtime/usage errors are distinct from gate failures (1)
	}
}
