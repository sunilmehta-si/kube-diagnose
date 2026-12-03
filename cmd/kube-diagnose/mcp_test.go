package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestMain lets the test binary stand in for kube-diagnose: run with KD_AS_MAIN=1, it is the command itself.
func TestMain(m *testing.M) {
	if os.Getenv("KD_AS_MAIN") == "1" {
		main()
	}
	os.Exit(m.Run())
}

// TestMCPOverPipes runs `kube-diagnose mcp` as a client does: a separate process, a request at a time over its
// stdin, each answer read from its stdout before the next request, then stdin closed to end it.
func TestMCPOverPipes(t *testing.T) {
	cmd := exec.Command(os.Args[0], "mcp", "--snapshot", "../../testdata/faults/kd-liveness-wrong-port.snapshot.json.gz")
	cmd.Env = append(os.Environ(), "KD_AS_MAIN=1", "KUBECONFIG=/dev/null")
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	answers := bufio.NewScanner(stdout)
	answers.Buffer(nil, 1<<20)
	ask := func(id int, method, params string) map[string]any {
		t.Helper()
		fmt.Fprintf(stdin, `{"jsonrpc":"2.0","id":%d,"method":%q,"params":%s}`+"\n", id, method, params)
		got := make(chan map[string]any, 1)
		go func() {
			var m map[string]any
			if answers.Scan() {
				json.Unmarshal(answers.Bytes(), &m)
			}
			got <- m
		}()
		select {
		case m := <-got:
			if m == nil || m["id"] != float64(id) {
				t.Fatalf("%s: answer %v (stderr: %s)", method, m, stderr.String())
			}
			return m
		case <-time.After(30 * time.Second):
			t.Fatalf("%s: no answer in 30s", method)
			return nil
		}
	}

	hello := ask(1, "initialize", `{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}`)
	if hello["result"].(map[string]any)["protocolVersion"] != "2025-06-18" {
		t.Errorf("initialize: %v", hello)
	}
	fmt.Fprintln(stdin, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	var names []string
	for _, tool := range ask(2, "tools/list", `{}`)["result"].(map[string]any)["tools"].([]any) {
		names = append(names, tool.(map[string]any)["name"].(string))
	}
	if strings.Join(names, " ") != "diagnose list_rules explain_rule" {
		t.Errorf("tools %v", names)
	}
	res := ask(3, "tools/call", `{"name":"diagnose","arguments":{}}`)["result"].(map[string]any)
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, "KD112") || !strings.Contains(text, "Liveness probe kills the container") {
		t.Errorf("diagnose:\n%s", text)
	}
	stdin.Close()
	if rest, _ := io.ReadAll(stdout); len(rest) != 0 {
		t.Errorf("more on stdout after the last answer: %q", rest)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("exit: %v (stderr: %s)", err, stderr.String())
	}
	// stderr is the server's log: one line per tool call.
	if !regexp.MustCompile(`^kube-diagnose diagnose \{\} in \d+m?s: ok\n$`).MatchString(stderr.String()) {
		t.Errorf("stderr: %q", stderr.String())
	}
}
