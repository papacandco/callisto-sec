// Package lint holds the repository guards that keep callisto-sec unable to
// start a process. The guard itself runs as a test (noexec_test.go).
package lint

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
)

// forbiddenImports are packages whose only purpose is starting processes.
var forbiddenImports = map[string]bool{
	"os/exec": true,
}

// forbiddenCalls maps an import path to the selectors that start or replace
// a process.
var forbiddenCalls = map[string]map[string]bool{
	"syscall":               {"Exec": true, "ForkExec": true, "StartProcess": true},
	"os":                    {"StartProcess": true},
	"golang.org/x/sys/unix": {"Exec": true},
}

// Violations parses one Go source file and reports every import of a
// forbidden package and every selector on a forbidden function, following
// import aliases.
func Violations(filename string, src []byte) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var out []string
	local := map[string]string{} // local name -> import path
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return nil, err
		}
		if forbiddenImports[path] {
			out = append(out, fmt.Sprintf("%s: import %q is forbidden", fset.Position(imp.Pos()), path))
		}
		name := defaultName(path)
		if imp.Name != nil {
			name = imp.Name.Name
		}
		local[name] = path
	}
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		path, ok := local[ident.Name]
		if !ok {
			return true
		}
		if forbiddenCalls[path][sel.Sel.Name] {
			out = append(out, fmt.Sprintf("%s: %s.%s is forbidden", fset.Position(sel.Pos()), path, sel.Sel.Name))
		}
		return true
	})
	return out, nil
}

func defaultName(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			return path[i+1:]
		}
	}
	return path
}
