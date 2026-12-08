package scanners

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// ErrToolNotFound возвращается (в обёртке), если бинарный файл внешнего сканера не
// установлен. Вызывающий код должен предупредить и пропустить сканер, а не прерывать всё сканирование.
var ErrToolNotFound = errors.New("tool not found in PATH")

// toolResult — результат запуска внешней команды.
type toolResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// runTool запускает binary с аргументами args (в каталоге dir, если он не пуст) и перехватывает вывод.
// Ненулевой код завершения здесь НЕ считается ошибкой: некоторые сканеры (gosec) завершаются с кодом 1,
// когда находят проблемы, поэтому решение принимает вызывающий код по коду возврата и stdout.
// Ошибку возвращают только сбой запуска процесса или отмена контекста.
func runTool(ctx context.Context, binary, dir string, args ...string) (*toolResult, error) {
	path, err := exec.LookPath(binary)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", binary, ErrToolNotFound)
	}

	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	runErr := cmd.Run()
	res := &toolResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	if runErr != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%s: %w", binary, ctx.Err())
		}
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			return res, nil
		}
		return nil, fmt.Errorf("%s: %w", binary, runErr)
	}
	return res, nil
}

// lastLines возвращает до n последних непустых строк b для сообщений об ошибках.
func lastLines(b []byte, n int) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
