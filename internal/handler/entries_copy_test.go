package handler

import (
	"testing"

	"schautrack/internal/model"
)

// An entry id an int4 column cannot hold is a malformed request, not a lookup:
// passed through, pgx fails to encode it for `id = ANY($2)` and the copy
// answers 500. Found by the OpenAPI contract fuzzer (entry_ids [276, 2705574952]).
func TestValidateCopySourceBoundsIDsToInt4(t *testing.T) {
	for name, tc := range map[string]struct {
		ids     []int
		wantMsg bool
	}{
		"largest int4 id":          {[]int{model.MaxID}, false},
		"one above int4":           {[]int{model.MaxID + 1}, true},
		"fuzzer value after valid": {[]int{276, 2705574952}, true},
		"zero":                     {[]int{0}, true},
		"negative":                 {[]int{-1}, true},
	} {
		t.Run(name, func(t *testing.T) {
			src, field, msg := validateCopySource(tc.ids, nil)
			if got := msg != ""; got != tc.wantMsg {
				t.Fatalf("validateCopySource(%v) msg = %q, want rejected=%v", tc.ids, msg, tc.wantMsg)
			}
			if tc.wantMsg && field != "entry_ids" {
				t.Errorf("field = %q, want entry_ids", field)
			}
			if !tc.wantMsg && len(src.IDs) != len(tc.ids) {
				t.Errorf("src.IDs = %v, want %v", src.IDs, tc.ids)
			}
		})
	}
}
