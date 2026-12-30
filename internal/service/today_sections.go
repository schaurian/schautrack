package service

import (
	"encoding/json"
	"fmt"
)

// The Today page's sections: which it shows and in what order (users.today_sections).
//
// DefaultTodaySections is the one default table on the server. The web
// (client/src/pages/Dashboard/todaySections.ts DEFAULT_TODAY_SECTIONS) and the
// app (TodayLogic.kt DEFAULT_TODAY_SECTIONS) keep a copy for a payload that
// lacks the setting; TestClientTodaySectionDefaultsMatchServer keeps all three
// equal.
var DefaultTodaySections = []string{"nutrition", "entries", "todos", "weight", "notes", "timeline"}

// MaxTodaySections caps a written list: every known section once.
var MaxTodaySections = len(DefaultTodaySections)

const (
	// TodaySectionEntries is the day's food log. It can move, never hide:
	// the page is where food is logged and an Entries card is how you reach it.
	TodaySectionEntries = "entries"
	// TodaySectionTodos and TodaySectionNotes are the existing feature
	// switches (users.todos_enabled / users.notes_enabled), not a flag of
	// this list: their visibility is read from and written to those columns.
	TodaySectionTodos = "todos"
	TodaySectionNotes = "notes"
)

// TodaySection is one row of the setting: a section id and whether Today shows it.
type TodaySection struct {
	ID      string `json:"id"`
	Visible bool   `json:"visible"`
}

// IsTodaySection reports whether id names a known section.
func IsTodaySection(id string) bool {
	for _, d := range DefaultTodaySections {
		if d == id {
			return true
		}
	}
	return false
}

// TodaySectionError says which element of a written list is wrong, for a 400 / 422.
type TodaySectionError struct {
	Index  int // -1 for the list as a whole
	Reason string
}

func (e *TodaySectionError) Error() string {
	if e.Index < 0 {
		return e.Reason
	}
	return fmt.Sprintf("item %d: %s", e.Index, e.Reason)
}

// ValidateTodaySections checks a list a client wants to store: known ids only,
// each at most once, at most MaxTodaySections, and entries never hidden. A
// partial list is fine; NormalizeTodaySections fills in the rest on read.
func ValidateTodaySections(list []TodaySection) error {
	if len(list) > MaxTodaySections {
		return &TodaySectionError{Index: -1, Reason: fmt.Sprintf("at most %d sections", MaxTodaySections)}
	}
	seen := map[string]bool{}
	for i, s := range list {
		if !IsTodaySection(s.ID) {
			return &TodaySectionError{Index: i, Reason: fmt.Sprintf("unknown section %q", s.ID)}
		}
		if seen[s.ID] {
			return &TodaySectionError{Index: i, Reason: fmt.Sprintf("section %q listed twice", s.ID)}
		}
		seen[s.ID] = true
		if s.ID == TodaySectionEntries && !s.Visible {
			return &TodaySectionError{Index: i, Reason: "the entries section cannot be hidden"}
		}
	}
	return nil
}

// StoredTodaySections is what goes into users.today_sections for a valid
// list: the order, and the visibility of the sections this setting owns.
// todos and notes carry no flag (their columns do), so the JSON can never
// disagree with them.
func StoredTodaySections(list []TodaySection) ([]byte, error) {
	type stored struct {
		ID      string `json:"id"`
		Visible *bool  `json:"visible,omitempty"`
	}
	out := make([]stored, 0, len(list))
	for _, s := range list {
		row := stored{ID: s.ID}
		if s.ID != TodaySectionTodos && s.ID != TodaySectionNotes {
			v := s.Visible
			row.Visible = &v
		}
		out = append(out, row)
	}
	return json.Marshal(out)
}

// NormalizeTodaySections turns the stored column into the full list every
// client renders: all known sections exactly once.
//
//   - NULL, a JSON null or anything that is not an array reads as the default.
//   - Unknown ids (a section since removed) and repeats are dropped.
//   - A known section missing from the list (one added after the list was
//     saved) goes where the default order puts it: right after the nearest
//     section that precedes it by default, or first when none does. It is
//     visible.
//   - entries is always visible; todos and notes take todosEnabled and
//     notesEnabled, whatever the JSON says.
func NormalizeTodaySections(raw []byte, todosEnabled, notesEnabled bool) []TodaySection {
	type stored struct {
		ID      string `json:"id"`
		Visible *bool  `json:"visible"`
	}
	var rows []stored
	if len(raw) > 0 {
		var probe any
		if json.Unmarshal(raw, &probe) == nil {
			if _, isArray := probe.([]any); isArray {
				// Element-wise, so one malformed element cannot discard the order.
				var elems []json.RawMessage
				_ = json.Unmarshal(raw, &elems)
				for _, el := range elems {
					var r stored
					if json.Unmarshal(el, &r) == nil {
						rows = append(rows, r)
					}
				}
			}
		}
	}

	out := make([]TodaySection, 0, len(DefaultTodaySections))
	seen := map[string]bool{}
	for _, r := range rows {
		if !IsTodaySection(r.ID) || seen[r.ID] {
			continue
		}
		seen[r.ID] = true
		visible := true
		if r.Visible != nil {
			visible = *r.Visible
		}
		out = append(out, TodaySection{ID: r.ID, Visible: visible})
	}

	for i, id := range DefaultTodaySections {
		if seen[id] {
			continue
		}
		at := 0
		for j := i - 1; j >= 0; j-- {
			if k := indexOfSection(out, DefaultTodaySections[j]); k >= 0 {
				at = k + 1
				break
			}
		}
		out = append(out, TodaySection{})
		copy(out[at+1:], out[at:])
		out[at] = TodaySection{ID: id, Visible: true}
		seen[id] = true
	}

	for i := range out {
		switch out[i].ID {
		case TodaySectionEntries:
			out[i].Visible = true
		case TodaySectionTodos:
			out[i].Visible = todosEnabled
		case TodaySectionNotes:
			out[i].Visible = notesEnabled
		}
	}
	return out
}

// TodaySectionFlag returns the visibility a written list gives id, and whether
// the list names it at all.
func TodaySectionFlag(list []TodaySection, id string) (visible, present bool) {
	for _, s := range list {
		if s.ID == id {
			return s.Visible, true
		}
	}
	return false, false
}

func indexOfSection(list []TodaySection, id string) int {
	for i, s := range list {
		if s.ID == id {
			return i
		}
	}
	return -1
}
