package handler

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestHandlersParseRowIDsThroughModel keeps the next route from parsing a row
// id with strconv.Atoi. Atoi accepts any int64, and a value above model.MaxID
// is not a missing row but a driver encoding error, answered as a 500.
// model.ParseID (for strings) and model.ValidID (for JSON numbers) are the
// one bound every route shares.
func TestHandlersParseRowIDsThroughModel(t *testing.T) {
	atoiID := regexp.MustCompile(`strconv\.Atoi\(chi\.URLParam\(`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			if atoiID.MatchString(line) {
				t.Errorf("%s:%d parses a path parameter with strconv.Atoi; use model.ParseID", f, i+1)
			}
		}
	}
}
