// Package collect reads a cluster through kubectl into a snapshot. kubectl does the talking: it already knows the
// user's contexts, credentials and auth plugins, and every read it makes is one the user can repeat by hand.
package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// Runner runs one kubectl command and returns its standard output.
type Runner interface {
	Run(ctx context.Context, args ...string) ([]byte, error)
}

// ErrNotReadOnly is returned for any kubectl command outside the read-only allowlist.
var ErrNotReadOnly = errors.New("refusing a kubectl command that is not read-only")

// CurrentNamespace is the one `kubectl config view` the collector runs: it prints the current context's namespace.
const CurrentNamespace = "config view --minify -o jsonpath={..namespace}"

// CheckReadOnly allows `kubectl get`, `kubectl logs`, `kubectl version`, `kubectl config current-context` and the
// CurrentNamespace lookup, and nothing else. Every kubectl call goes through it, so kube-diagnose cannot change a cluster or a kubeconfig even if
// a bug builds the wrong arguments.
func CheckReadOnly(args []string) error {
	if len(args) == 0 {
		return ErrNotReadOnly
	}
	for _, a := range args {
		switch {
		// Watching never returns, --raw reaches arbitrary API paths, and -f/-k read manifests the caller chose.
		case a == "-w", a == "--watch", a == "--watch-only", strings.HasPrefix(a, "--watch="), strings.HasPrefix(a, "--watch-only="),
			a == "-f", a == "--follow", strings.HasPrefix(a, "--follow="),
			a == "--raw", strings.HasPrefix(a, "--raw="), strings.HasPrefix(a, "--filename"),
			a == "-k", strings.HasPrefix(a, "--kustomize"):
			return fmt.Errorf("%w: flag %s", ErrNotReadOnly, a)
		}
		if c := blockedShorthand(a); c != 0 {
			return fmt.Errorf("%w: flag -%c in %s", ErrNotReadOnly, c, a)
		}
	}
	switch args[0] {
	case "get", "logs", "version":
		return nil
	case "config":
		if len(args) == 2 && args[1] == "current-context" || strings.Join(args, " ") == CurrentNamespace {
			return nil
		}
	}
	return fmt.Errorf("%w: kubectl %s", ErrNotReadOnly, strings.Join(args, " "))
}

// blockedShorthand finds -w, -f or -k in a group of short flags, the way kubectl's flag parser reads one: "-Aw" is
// -A and -w, "-f=x.yaml" and "-fx.yaml" are -f with a value. It reads the group up to the first flag that takes a
// value, so "-nkube-system" is -n and its value, not -k.
func blockedShorthand(a string) byte {
	if len(a) < 2 || a[0] != '-' || a[1] == '-' {
		return 0
	}
	for i := 1; i < len(a); i++ {
		switch c := a[i]; c {
		case 'w', 'f', 'k':
			return c
		case 'A', 'R', 'h', 'p': // flags without a value: the next character is another flag
		default:
			return 0
		}
	}
	return 0
}

// Kubectl runs the kubectl binary, adding --context when one is set.
type Kubectl struct {
	Path    string // default "kubectl"
	Context string
}

func (k Kubectl) Run(ctx context.Context, args ...string) ([]byte, error) {
	if err := CheckReadOnly(args); err != nil {
		return nil, err
	}
	full := append([]string{}, args...)
	// The namespace lookup takes --context too, so it reads that context's namespace; current-context does not.
	if k.Context != "" && !(args[0] == "config" && args[1] == "current-context") {
		full = append(full, "--context", k.Context)
	}
	bin := k.Path
	if bin == "" {
		bin = "kubectl"
	}
	cmd := exec.CommandContext(ctx, bin, full...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return stdout.Bytes(), &CommandError{Args: full, Message: msg}
	}
	return stdout.Bytes(), nil
}

// CommandError is a kubectl command that exited non-zero, with what it printed on stderr.
type CommandError struct {
	Args    []string
	Message string
}

func (e *CommandError) Error() string {
	return fmt.Sprintf("kubectl %s: %s", strings.Join(e.Args, " "), e.Message)
}

// Forbidden reports whether the error is an RBAC denial.
func Forbidden(err error) bool {
	var ce *CommandError
	return errors.As(err, &ce) && strings.Contains(strings.ToLower(ce.Message), "forbidden")
}
