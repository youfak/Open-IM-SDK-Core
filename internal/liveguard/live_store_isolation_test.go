package liveguard

import (
	"go/build/constraint"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	modulePath = "github.com/openimsdk/openim-sdk-core/v3"
	storeDir   = "e2eelive/livestore"
	storePath  = modulePath + "/" + storeDir
	liveTag    = "e2ee_live"
)

// moduleRoot walks up from the directory of this test to the module root.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("working directory: %v", err)
	}
	for {
		body, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err == nil && strings.Contains(string(body), "module "+modulePath) {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("the module root was not found")
		}
		dir = parent
	}
}

// buildConstraint returns the //go:build expression of a Go file, or nil when
// the file has none.
func buildConstraint(t *testing.T, path string) constraint.Expr {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	for _, line := range strings.Split(string(body), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if !strings.HasPrefix(trimmed, "//") {
			break
		}
		if !strings.HasPrefix(trimmed, "//go:build") {
			continue
		}
		expr, err := constraint.Parse(trimmed)
		if err != nil {
			t.Fatalf("parse the build constraint of %s: %v", path, err)
		}
		return expr
	}
	return nil
}

// negatedTags collects the tags an expression requires to be absent.
//
// Only a tag that must be absent in every satisfying assignment is collected:
// a negated tag inside a disjunction is one way to satisfy that branch, not a
// requirement of the whole expression.
func negatedTags(expr constraint.Expr) map[string]bool {
	out := make(map[string]bool)
	collectNegated(expr, false, out)
	return out
}

func collectNegated(expr constraint.Expr, inOr bool, out map[string]bool) {
	switch e := expr.(type) {
	case *constraint.NotExpr:
		if tag, ok := e.X.(*constraint.TagExpr); ok && !inOr {
			out[tag.Tag] = true
		}
	case *constraint.AndExpr:
		collectNegated(e.X, inOr, out)
		collectNegated(e.Y, inOr, out)
	case *constraint.OrExpr:
		collectNegated(e.X, true, out)
		collectNegated(e.Y, true, out)
	}
}

// requiresLiveTag reports whether a file is excluded from every build that
// does not set e2ee_live, whatever else that build sets.
//
// The property that matters is the first one: with e2ee_live absent and every
// other tag present the file must not be compiled, so no production build can
// reach it. The second one only rules out a constraint that excludes the file
// from every build at all, which would make the first one vacuous.
func requiresLiveTag(expr constraint.Expr) bool {
	if expr == nil {
		return false
	}
	absent := expr.Eval(func(tag string) bool { return tag != liveTag })
	if absent {
		return false
	}
	negated := negatedTags(expr)
	return expr.Eval(func(tag string) bool { return tag == liveTag || !negated[tag] })
}

// TestLiveStoreIsExcludedFromEveryProductionBuild is the guard for the test
// only secure store of the live harness.
//
// The store exists because a Linux container has no operating system store to
// enroll a device identity into. It must never reach a shipped binary, so this
// test states the two properties that make that true and fails when either is
// lost: every file of the store requires the e2ee_live build tag, and no file
// outside the harness imports it.
func TestLiveStoreIsExcludedFromEveryProductionBuild(t *testing.T) {
	root := moduleRoot(t)

	storeRoot := filepath.Join(root, filepath.FromSlash(storeDir))
	items, err := os.ReadDir(storeRoot)
	if err != nil {
		t.Fatalf("the live store package is missing, so this guard has nothing to check: %v", err)
	}
	files := 0
	for _, item := range items {
		if item.IsDir() || !strings.HasSuffix(item.Name(), ".go") {
			continue
		}
		files++
		path := filepath.Join(storeRoot, item.Name())
		if !requiresLiveTag(buildConstraint(t, path)) {
			t.Fatalf("%s does not require the %s build tag, so a production build can compile it", path, liveTag)
		}
	}
	if files == 0 {
		t.Fatal("the live store package holds no Go file")
	}

	importers := 0
	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			name := entry.Name()
			if path != root && (strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor" || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range parsed.Imports {
			if strings.Trim(spec.Path.Value, `"`) != storePath {
				continue
			}
			importers++
			rel, relErr := filepath.Rel(root, path)
			if relErr != nil {
				return relErr
			}
			slash := filepath.ToSlash(rel)
			if !strings.HasPrefix(slash, "e2eelive/") {
				t.Fatalf("%s imports the live test store; only the harness may", slash)
			}
			if !requiresLiveTag(buildConstraint(t, path)) {
				t.Fatalf("%s imports the live test store without requiring the %s build tag", slash, liveTag)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk the module: %v", err)
	}
	if importers == 0 {
		t.Fatalf("nothing imports %s, so the harness lost its store", storePath)
	}
}
