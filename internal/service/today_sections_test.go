package service

import (
	"reflect"
	"strings"
	"testing"
)

func sectionIDs(list []TodaySection) []string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = s.ID
	}
	return out
}

func TestValidateTodaySections(t *testing.T) {
	all := func() []TodaySection {
		out := []TodaySection{}
		for _, id := range DefaultTodaySections {
			out = append(out, TodaySection{ID: id, Visible: true})
		}
		return out
	}
	cases := []struct {
		name    string
		list    []TodaySection
		wantErr string
	}{
		{"empty list", nil, ""},
		{"full default", all(), ""},
		{"partial, reordered", []TodaySection{{ID: "timeline", Visible: true}, {ID: "entries", Visible: true}}, ""},
		{"hidden timeline", []TodaySection{{ID: "timeline", Visible: false}}, ""},
		{"unknown id", []TodaySection{{ID: "water", Visible: true}}, "unknown section"},
		{"empty id", []TodaySection{{ID: "", Visible: true}}, "unknown section"},
		{"case matters", []TodaySection{{ID: "Entries", Visible: true}}, "unknown section"},
		{"duplicate", []TodaySection{{ID: "weight", Visible: true}, {ID: "weight", Visible: false}}, "listed twice"},
		{"too many", append(all(), TodaySection{ID: "weight", Visible: true}), "at most 6"},
		{"entries hidden", []TodaySection{{ID: "entries", Visible: false}}, "cannot be hidden"},
	}
	for _, c := range cases {
		err := ValidateTodaySections(c.list)
		if c.wantErr == "" && err != nil {
			t.Errorf("%s: unexpected error %v", c.name, err)
		}
		if c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
			t.Errorf("%s: error = %v, want one containing %q", c.name, err, c.wantErr)
		}
	}
}

func TestNormalizeTodaySections(t *testing.T) {
	def := DefaultTodaySections
	cases := []struct {
		name         string
		raw          string
		todos, notes bool
		wantOrder    []string
		wantHidden   []string
	}{
		{"NULL is the default", "", true, true, def, nil},
		{"JSON null is the default", "null", true, true, def, nil},
		{"an object is the default", `{"id":"weight"}`, true, true, def, nil},
		{"a string is the default", `"timeline"`, true, true, def, nil},
		{"broken JSON is the default", `[{"id":`, true, true, def, nil},
		{"empty array is the default", `[]`, true, true, def, nil},
		{"full custom order kept",
			`[{"id":"timeline","visible":true},{"id":"weight","visible":false},{"id":"entries","visible":true},{"id":"nutrition","visible":true},{"id":"notes"},{"id":"todos"}]`,
			true, true,
			[]string{"timeline", "weight", "entries", "nutrition", "notes", "todos"}, []string{"weight"}},
		{"unknown and repeated ids dropped",
			`[{"id":"water","visible":true},{"id":"timeline","visible":false},{"id":"timeline","visible":true},42,{"id":"nutrition"}]`,
			true, true,
			// timeline, nutrition kept; entries..notes go after nutrition (their default predecessor chain).
			[]string{"timeline", "nutrition", "entries", "todos", "weight", "notes"}, []string{"timeline"}},
		{"a missing section goes to its default position",
			// As if "weight" had been added after this list was saved.
			`[{"id":"nutrition","visible":true},{"id":"entries","visible":true},{"id":"todos"},{"id":"notes"},{"id":"timeline","visible":true}]`,
			true, true, def, nil},
		{"a missing first section goes first",
			`[{"id":"timeline","visible":false},{"id":"entries","visible":true}]`,
			true, true,
			[]string{"nutrition", "timeline", "entries", "todos", "weight", "notes"}, []string{"timeline"}},
		{"todos and notes follow their columns",
			`[{"id":"todos","visible":true},{"id":"notes","visible":true}]`,
			false, false,
			// nutrition goes first, entries after it, weight after todos, timeline last.
			def, nil},
		{"entries is always visible", `[{"id":"entries","visible":false}]`, true, true, def, nil},
	}
	for _, c := range cases {
		got := NormalizeTodaySections([]byte(c.raw), c.todos, c.notes)
		if len(got) != len(def) {
			t.Fatalf("%s: %d sections, want %d: %v", c.name, len(got), len(def), got)
		}
		if len(c.wantOrder) > 0 && !reflect.DeepEqual(sectionIDs(got), c.wantOrder) {
			t.Errorf("%s: order = %v, want %v", c.name, sectionIDs(got), c.wantOrder)
		}
		hidden := map[string]bool{}
		for _, h := range c.wantHidden {
			hidden[h] = true
		}
		if !c.todos {
			hidden["todos"] = true
		}
		if !c.notes {
			hidden["notes"] = true
		}
		for _, s := range got {
			if s.Visible == hidden[s.ID] {
				t.Errorf("%s: %s visible = %v, want %v", c.name, s.ID, s.Visible, !hidden[s.ID])
			}
		}
	}
}

// What is stored never carries a flag for todos or notes: their columns own it.
func TestStoredTodaySectionsOmitsFeatureFlags(t *testing.T) {
	b, err := StoredTodaySections([]TodaySection{
		{ID: "timeline", Visible: false}, {ID: "todos", Visible: true}, {ID: "notes", Visible: false}, {ID: "entries", Visible: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"id":"timeline","visible":false},{"id":"todos"},{"id":"notes"},{"id":"entries","visible":true}]`
	if string(b) != want {
		t.Errorf("stored = %s, want %s", b, want)
	}
	// And reading it back takes the columns.
	got := NormalizeTodaySections(b, false, true)
	if v, _ := TodaySectionFlag(got, "todos"); v {
		t.Error("todos visible after a write with todos_enabled false")
	}
	if v, _ := TodaySectionFlag(got, "notes"); !v {
		t.Error("notes hidden after a write with notes_enabled true")
	}
}
