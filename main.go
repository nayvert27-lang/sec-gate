package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/nayvert27-lang/sec-gate/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		var exitErr *cmd.ExitError
		if errors.As(err, &exitErr) {
			fmt.Fprintln(os.Stderr, exitErr.Msg)
			os.Exit(exitErr.Code)
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2) // ошибки выполнения и использования отличаются от провала контроля (1)
	}
}
