package auth_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestOnlyAuthMakesACaller: how far a caller reaches is decided by Principal.Caller or
// Principal.PlatformCaller from the route's declaration, so a feature cannot widen its reach by
// passing a role or a flag of its own. Go cannot keep an exported constructor to one package, so this
// reads every production file and fails when one outside internal/auth (and internal/store, which
// defines it) calls store.CallerFor.
func TestOnlyAuthMakesACaller(t *testing.T) {
	t.Parallel()

	for _, dir := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return walkErr
			}

			slashed := filepath.ToSlash(path)
			if strings.Contains(slashed, "/internal/auth/") || strings.Contains(slashed, "/internal/store/") {
				return nil
			}

			for _, at := range callsOf(t, path, "CallerFor") {
				t.Errorf("%s calls CallerFor at %v; obtain the caller from Principal.Caller() or PlatformCaller()", slashed, at)
			}

			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
}

// callsOf returns the positions of the calls of a function or method named name in the file.
func callsOf(t *testing.T, path, name string) []token.Position {
	t.Helper()

	fset := token.NewFileSet()

	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	var found []token.Position

	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}

		switch fn := call.Fun.(type) {
		case *ast.SelectorExpr:
			if fn.Sel.Name == name {
				found = append(found, fset.Position(fn.Pos()))
			}
		case *ast.Ident:
			if fn.Name == name {
				found = append(found, fset.Position(fn.Pos()))
			}
		}

		return true
	})

	return found
}
