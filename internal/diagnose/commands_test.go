package diagnose

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

func TestKubectlQuotesEachArgument(t *testing.T) {
	for _, c := range []struct{ got, want string }{
		{kubectl("get", "pods", "-n", "shop", "--show-labels"), "kubectl get pods -n shop --show-labels"},
		{kubectl("get", "service", "a; id", "-n", "x y"), "kubectl get service 'a; id' -n 'x y'"},
		{kubectl("get", "pods", "-n", "shop", "-l", "app in (web,api)"), "kubectl get pods -n shop -l 'app in (web,api)'"},
		// A cluster-wide object has no namespace, and its command no -n.
		{kubectl("get", "clusterroles", "-n", ""), "kubectl get clusterroles"},
		{kubectl("get", "clusterroles", "-n", "", "-o", "yaml"), "kubectl get clusterroles -o yaml"},
		// A shell takes the backslash out of an unquoted word, and the column then names a field that is not there.
		{kubectl("get", "nodes", "-o", `custom-columns=GPU:.status.allocatable.nvidia\.com/gpu`), `kubectl get nodes -o 'custom-columns=GPU:.status.allocatable.nvidia\.com/gpu'`},
		{labelWords(map[string]string{"tier": "front", "app": "web"}), "app=web tier=front"},
		{labelWords(map[string]string{"app": "$(id)"}), "'app=$(id)'"},
		{labelWords(nil), ""},
	} {
		if c.got != c.want {
			t.Errorf("got  %s\nwant %s", c.got, c.want)
		}
	}
}

// TestAShellReadsTheWordsAsTheyWere runs what kubectl() writes through a shell, with a function in kubectl's place that
// prints its arguments.
func TestAShellReadsTheWordsAsTheyWere(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	args := []string{"get", "role", "it's; echo $HOME `id` \\ \"x\"", "-n", "a&b|c", "-o", dataKeysTemplate, "-l", "k=*"}
	out, err := exec.Command(sh, "-c", `kubectl() { for a in "$@"; do printf '%s\0' "$a"; done; }; `+kubectl(args...)).Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSuffix(string(out), "\x00"); got != strings.Join(args, "\x00") {
		t.Errorf("a shell read %q\nwant         %q", strings.Split(got, "\x00"), args)
	}
}

// quotes are the helpers that quote what they put into a command, and the values that need none: this package's own
// resource names, a kind's name in lower case, and an index.
var quotes = regexp.MustCompile(`^(?:word|words|labelWords|nsFlag|shq|kubectl|cmd[A-Z]\w*)\(|^res[A-Z]\w*$|[kK]ind\)?$|\.resource$|^i$`)

// commandEnds is where a command inside a sentence stops: the bracket or punctuation after it, or the sentence going on.
var commandEnds = regexp.MustCompile(`\)[.,: ;]|\)$|; |\. |\, |: |\.$| (?:shows|against|gives|says|say|follows|then|instead|and|to) `)

// TestNoCommandHoldsANameAsItIs reads the rules' source. A name from a cluster goes into a command through kubectl(),
// or through word() and its like where the command is part of a sentence. A command put together with + or a bare %s
// runs what the name says, and nothing about the finding looks wrong.
func TestNoCommandHoldsANameAsItIs(t *testing.T) {
	verb := regexp.MustCompile(`%%|%[-+# 0-9.]*[a-zA-Z]`)
	files, _ := filepath.Glob("*.go")
	formats := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") || name == "index.go" { // index.go holds the helpers
			continue
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		text := func(e ast.Expr) string { return exprText(e) }
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BinaryExpr:
				if l, ok := x.X.(*ast.BasicLit); ok && x.Op == token.ADD && l.Kind == token.STRING {
					if s, _ := strconv.Unquote(l.Value); strings.HasPrefix(s, "kubectl ") {
						t.Errorf("%s: a command is put together with +; write it with kubectl()", fset.Position(x.Pos()))
					}
				}
			case *ast.CallExpr:
				if text(x.Fun) != "fmt.Sprintf" || len(x.Args) == 0 {
					return true
				}
				l, ok := x.Args[0].(*ast.BasicLit)
				if !ok {
					return true
				}
				format, _ := strconv.Unquote(l.Value)
				i := 0
				for _, m := range verb.FindAllStringIndex(format, -1) {
					if format[m[0]:m[1]] == "%%" {
						continue
					}
					i++
					start := strings.LastIndex(format[:m[0]], "kubectl ")
					if start < 0 || i >= len(x.Args) || commandEnds.MatchString(format[start:m[0]]) {
						continue
					}
					formats++
					if arg := text(x.Args[i]); !quotes.MatchString(arg) {
						t.Errorf("%s: %s goes into a command as it is: %q; wrap it in word()", fset.Position(x.Args[i].Pos()), arg, format[start:m[1]])
					}
				}
			}
			return true
		})
	}
	if formats < 80 {
		t.Errorf("looked at %d names in commands, which is too few: has the way the rules write them changed?", formats)
	}
}

// exprText is an expression as the source has it, as far as the test above needs: names, selectors and calls.
func exprText(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return exprText(x.X) + "." + x.Sel.Name
	case *ast.CallExpr:
		args := make([]string, len(x.Args))
		for i, a := range x.Args {
			args[i] = exprText(a)
		}
		return exprText(x.Fun) + "(" + strings.Join(args, ", ") + ")"
	}
	return "an expression"
}

// TestARoleNeedNotHaveItsBindingsNamespace: the command that looks for a role a RoleBinding names.
func TestARoleNeedNotHaveItsBindingsNamespace(t *testing.T) {
	var b kube.RoleBinding
	b.Metadata = kube.ObjectMeta{Name: "ci", Namespace: "shop"}
	b.RoleRef.Kind = "Role"
	if got := roleNamespace(b); got != "shop" {
		t.Errorf("a Role is in its binding's namespace, got %q", got)
	}
	b.RoleRef.Kind = "ClusterRole"
	if got := roleNamespace(b); got != "" {
		t.Errorf("a ClusterRole has no namespace, got %q", got)
	}
}
