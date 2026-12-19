package sysutil

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

// Runner abstracts command execution so OS interactions can be unit tested.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) error
	Output(ctx context.Context, name string, args ...string) ([]byte, error)
	RunWithStdin(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, error)
	LookPath(file string) (string, error)
}

// ExecRunner executes real commands via os/exec.
type ExecRunner struct {
	Env []string
}

// NewExecRunner returns a Runner backed by os/exec.
func NewExecRunner() *ExecRunner {
	return &ExecRunner{}
}

// WithEnv returns a copy of r with additional KEY=VALUE environment entries appended.
func (r *ExecRunner) WithEnv(env ...string) Runner {
	merged := make([]string, 0, len(r.Env)+len(env))
	merged = append(merged, r.Env...)
	merged = append(merged, env...)
	return &ExecRunner{Env: merged}
}

// WithEnv appends environment entries to r when supported (ExecRunner or custom fakes implementing WithEnv).
func WithEnv(r Runner, env ...string) Runner {
	if len(env) == 0 || r == nil {
		return r
	}
	if we, ok := r.(interface{ WithEnv(...string) Runner }); ok {
		return we.WithEnv(env...)
	}
	return r
}

// Run executes name with args and returns an error containing stderr output on failure.
func (r *ExecRunner) Run(ctx context.Context, name string, args ...string) error {
	_, err := r.RunWithStdin(ctx, nil, name, args...)
	return err
}

// Output executes name with args and returns stdout, or an error including stderr.
func (r *ExecRunner) Output(ctx context.Context, name string, args ...string) ([]byte, error) {
	return r.RunWithStdin(ctx, nil, name, args...)
}

// RunWithStdin executes name with args and optional stdin, returning stdout.
func (r *ExecRunner) RunWithStdin(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if len(r.Env) > 0 {
		cmd.Env = append(os.Environ(), r.Env...)
	}
	if stdin != nil {
		cmd.Stdin = stdin
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return stdout.Bytes(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, msg)
		}
		return stdout.Bytes(), fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return stdout.Bytes(), nil
}

// LookPath searches for an executable named file in PATH.
func (r *ExecRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}
