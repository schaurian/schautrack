package openapi

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// problemSlugRe finds the specific problem types the server emits: an
// apierr.New(status, "slug", …) call, or a Type assigned the full URI.
var problemSlugRe = regexp.MustCompile(
	`apierr\.New\([^,]+,\s*"([a-z][a-z-]*)"|\.Type = "https://schautrack\.com/problems/([a-z][a-z-]*)"`)

// tableSlugRe reads the slugs out of the "these name a specific cause" table.
var tableSlugRe = regexp.MustCompile("(?m)^\\| `([a-z][a-z-]*)` \\|")

// TestProblemTypesTableMatchesEmitters (API-25): the documentation says to
// branch on `type` and lists the specific ones, but three emitted types were
// missing and one listed type was emitted by nothing. Every specific type the
// code emits (outside internal/apierr, whose helpers are the generic per-status
// types) must be in the table, and every table row must be emitted somewhere.
func TestProblemTypesTableMatchesEmitters(t *testing.T) {
	emitted := map[string]string{}
	root := ".."
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if base := d.Name(); base == "apierr" || base == "openapi" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range problemSlugRe.FindAllStringSubmatch(string(src), -1) {
			slug := m[1] + m[2]
			emitted[slug] = path
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(emitted) == 0 {
		t.Fatal("found no emitted problem types; the scan is broken")
	}

	documented := map[string]bool{}
	for _, m := range tableSlugRe.FindAllStringSubmatch(apiDescription, -1) {
		documented[m[1]] = true
	}

	var missing, stale []string
	for slug, where := range emitted {
		if !documented[slug] {
			missing = append(missing, slug+" ("+where+")")
		}
	}
	for slug := range documented {
		if _, ok := emitted[slug]; !ok {
			stale = append(stale, slug)
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	if len(missing) > 0 {
		t.Errorf("problem types emitted but missing from the table in apiDescription: %v", missing)
	}
	if len(stale) > 0 {
		t.Errorf("problem types in the table that nothing emits: %v", stale)
	}
}

// TestEveryLinkedUserOperationDocuments400 (API-30): a malformed `user`
// parameter is a 400 on every read that takes it; GET /saved-foods did not
// document one.
func TestEveryLinkedUserOperationDocuments400(t *testing.T) {
	doc := Build("test", "")
	for path, item := range doc.Paths {
		for method, op := range item.Operations() {
			for _, p := range op.Parameters {
				if p.Name == linkedUserParam.Name && p.In == linkedUserParam.In {
					if _, ok := op.Responses["400"]; !ok {
						t.Errorf("%s %s takes ?user= but documents no 400", method, path)
					}
				}
			}
		}
	}
}
