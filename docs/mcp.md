# kube-diagnose for AI clients (MCP)

`kube-diagnose mcp` serves kube-diagnose to an AI client over the [Model Context
Protocol](https://modelcontextprotocol.io): the client starts it, talks to it over stdin and stdout, and its model
can call three tools. Nothing new is installed: it is the same binary, with the same read-only kubectl allowlist,
and no dependency beyond the Go standard library.

| Tool | What it does |
|---|---|
| `diagnose` | Reads a namespace, or every namespace, and returns the report: each root cause with its rule, the object to change, the evidence with the kubectl command that shows it, and the fix. As text for the model, and as data (`structuredContent`, with an `outputSchema`) for a client that acts on it. Arguments: `namespace`, `all_namespaces`, `ignore` (rule IDs), `min_severity`, `max_findings` (default 25, most severe first). |
| `list_rules` | Lists the rules, or those whose title or description mention every word of `query`, or a range such as `KD14`. |
| `explain_rule` | Says what one rule (`id`, such as `KD101`) detects and the evidence it rests on. |

One prompt, `triage` (argument: `namespace`), asks the model to call `diagnose` and explain each finding: what is
broken, the evidence with its kubectl command, and the exact fix, changing nothing. In Claude Code it is the slash
command `/mcp__kube-diagnose__triage shop`.

The rules are also resources, to attach to a conversation: `kube-diagnose://rules`, every rule as one table, and
`kube-diagnose://rules/KD101`, one rule.

Every tool is marked read-only and idempotent. kube-diagnose runs only `kubectl get`, `logs`, `version`,
`config current-context` and the lookup of the context's namespace, whatever the model asks.

## Claude Code

```bash
claude mcp add kube-diagnose -- kube-diagnose mcp -n shop
```

Then ask "why is checkout down in shop?" and the model calls `diagnose`. Add `--scope project` to write the server
to the repository's `.mcp.json`, for everyone who works on it.

## Claude Desktop and other clients

Add the server to the client's configuration; for Claude Desktop that is `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "kube-diagnose": {
      "command": "/usr/local/bin/kube-diagnose",
      "args": ["mcp", "--allow-namespaces", "shop,payments", "--kubectl", "/usr/local/bin/kubectl"],
      "env": {"KUBECONFIG": "/Users/you/.kube/config"}
    }
  }
}
```

A desktop app does not start servers from your shell, so it may not have your `PATH` or `KUBECONFIG`: give the
absolute path of both binaries and the kubeconfig.

## Try it without a client

The protocol is one JSON message per line, so a shell can play the client. On a recording from the fault suite,
with no cluster:

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"diagnose","arguments":{}}}' |
  kube-diagnose mcp --snapshot testdata/faults/kd-liveness-wrong-port.snapshot.json.gz
```

The second line it prints is the report, as the model would get it: KD112, a liveness probe on the wrong port.

## Flags

| Flag | Effect |
|---|---|
| `-n`, `--namespace` | The namespace `diagnose` reads when the model names none (default: the kubectl context's). |
| `-A`, `--all-namespaces` | Read every namespace when the model names none. |
| `--context` | The kubectl context every call uses. |
| `--allow-namespaces` | The only namespaces the model may read, comma-separated. Others, and every namespace at once, are refused, and the tool's description tells the model the list. Without `-n`, the first listed is the default. What a read of one namespace takes from outside it is unchanged: the cluster's own objects (nodes, namespaces' names and labels and the like) and, where the Prometheus Operator runs, the Prometheus objects' selectors, what RBAC grants their ServiceAccounts, and the selectors of monitors elsewhere that look into the namespace. |
| `--redact` | Replace names, images and IP addresses with pseudonyms and drop logs before a report leaves the server, as `record --redact` does, for a model you do not want to show your cluster's names. The tool's description tells the model the names are not real. |
| `--snapshot` | Serve a recording (`kube-diagnose record`) instead of a cluster; no kubectl runs. A call that names one of its namespaces gets the findings about that namespace. |
| `--kubectl` | The absolute path of kubectl. |
| `--log-lines`, `--max-logs` | As for the command line. |

## What the model sees

A report goes to the model the client uses: names, event messages and log lines from the namespaces it reads. To
limit that, use `--allow-namespaces`, `--redact`, or both. Each call reads the cluster afresh (up to three minutes);
when the client sends a `progressToken`, the server says when the read is done and how much it is diagnosing. A
call the client cancels stops its kubectl commands.

The server speaks protocol revisions 2025-11-25, 2025-06-18, 2025-03-26 and 2024-11-05, newline-delimited JSON-RPC
over stdio. A client of an older revision gets only what that revision defines: no titles, output schemas or
structuredContent before 2025-06-18, no tool annotations before 2025-03-26. Nothing but protocol messages goes to stdout; stderr, which clients keep as the server's log, gets one line per tool call: the tool, its arguments, how long it took and whether it failed.
