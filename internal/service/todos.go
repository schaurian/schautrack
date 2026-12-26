package service

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const MaxTodos = 20

type Schedule struct {
	Type string `json:"type"`
	Days []int  `json:"days,omitempty"`
}

func IsScheduledForDate(scheduleJSON json.RawMessage, dateStr string) bool {
	if len(scheduleJSON) == 0 || dateStr == "" {
		return false
	}
	var s Schedule
	if err := json.Unmarshal(scheduleJSON, &s); err != nil {
		return false
	}
	if s.Type == "daily" {
		return true
	}
	if s.Type == "weekdays" && len(s.Days) > 0 {
		t, err := time.Parse("2006-01-02", dateStr)
		if err != nil {
			return false
		}
		wd := int(t.Weekday()) // 0=Sun
		isoDay := wd
		if isoDay == 0 {
			isoDay = 7
		}
		for _, d := range s.Days {
			if d == isoDay {
				return true
			}
		}
	}
	return false
}

// ComputeStreak calculates the current completion streak and the earliest
// consecutive missed scheduled day for a single todo, walking backwards from
// asOf (an "YYYY-MM-DD" date). completionDates is the set of dates on which the
// todo was completed (order and duplicates do not matter); callers pass every
// completion on or before asOf.
//
// streak is the number of consecutive *scheduled* days ending at asOf
// (inclusive) that have a completion, looking back up to 365 days. Days on
// which the todo is not scheduled are skipped and never break the streak. The
// walk stops at the first scheduled day without a completion, so a todo that is
// scheduled for asOf but not yet completed yields a streak of 0.
//
// missedSince is the earliest scheduled day within the previous 30 days
// (strictly before asOf) that begins the unbroken run of missed scheduled days
// leading up to asOf. It is only reported when asOf itself has no completion; if
// asOf is completed, or the immediately preceding scheduled day was completed,
// missedSince is "".
//
// createdOn is the todo's creation date ("YYYY-MM-DD") on its owner's calendar.
// A day before it never counts as missed: the todo did not exist yet, so a todo
// created today reports no missedSince, and one created three days ago and
// never done reports its creation day at most. "" leaves the walk unbounded
// (the full 30 days). The streak is deliberately not bounded by it —
// completions may be back-dated or imported from before the row was created.
//
// An unparseable asOf yields (0, "").
func ComputeStreak(scheduleJSON json.RawMessage, completionDates []string, asOf, createdOn string) (streak int, missedSince string) {
	// The walks below read no date before StreakWindowStart(asOf).
	start, err := time.Parse("2006-01-02", asOf)
	if err != nil {
		return 0, ""
	}

	completed := make(map[string]bool, len(completionDates))
	for _, d := range completionDates {
		completed[d] = true
	}

	// Streak: walk backwards from asOf (inclusive), counting consecutive
	// scheduled days that have a completion. Stop at the first scheduled,
	// uncompleted day. Unscheduled days are skipped.
	for i := 0; i < StreakLookbackDays; i++ {
		d := start.AddDate(0, 0, -i).Format("2006-01-02")
		if !IsScheduledForDate(scheduleJSON, d) {
			continue
		}
		if completed[d] {
			streak++
		} else {
			break
		}
	}

	// missed_since: only when asOf itself is not completed. Walk backwards from
	// the day before asOf up to 30 days, recording the earliest scheduled day in
	// the unbroken run of missed scheduled days. Stop at the first completed
	// scheduled day, or at the day before the todo was created.
	if !completed[asOf] {
		for i := 1; i <= 30; i++ {
			d := start.AddDate(0, 0, -i).Format("2006-01-02")
			if createdOn != "" && d < createdOn {
				break
			}
			if !IsScheduledForDate(scheduleJSON, d) {
				continue
			}
			if completed[d] {
				break
			}
			missedSince = d
		}
	}

	return streak, missedSince
}

// StreakLookbackDays is how many days, asOf included, ComputeStreak looks at:
// a streak is capped there, and missedSince looks back 30 days, well inside.
const StreakLookbackDays = 365

// StreakWindowStart is the earliest date ComputeStreak can read for asOf, so
// callers load completion history from that day on instead of the todo's whole
// life (years of rows for a daily todo, all discarded). An unparseable asOf
// yields "", which loads nothing older than nothing: ComputeStreak returns
// (0, "") for it anyway.
func StreakWindowStart(asOf string) string {
	t, err := time.Parse("2006-01-02", asOf)
	if err != nil {
		return ""
	}
	return t.AddDate(0, 0, -(StreakLookbackDays - 1)).Format("2006-01-02")
}

// TodoShownOn reports whether a todo scheduled for date belongs on that day's
// list. A day before the todo was created (createdOn, on its owner's calendar)
// does not: the todo did not exist yet, and listing it there showed an
// unchecked box on every past scheduled day. Two exceptions keep data visible:
// createdOn "" (created_at is nullable, so the day is unknown) and a day that
// already has a completion — completions may be back-dated or imported from
// before the row was created, as ComputeStreak notes, and hiding a done day
// would make that record unreachable.
func TodoShownOn(createdOn, date string, completed bool) bool {
	return createdOn == "" || createdOn <= date || completed
}

type ValidateScheduleResult struct {
	Ok       bool
	Schedule json.RawMessage
	Error    string
}

func ValidateSchedule(raw any) ValidateScheduleResult {
	m, ok := raw.(map[string]any)
	if !ok || m == nil {
		return ValidateScheduleResult{Ok: false, Error: "Schedule is required"}
	}

	typ, _ := m["type"].(string)
	if typ == "daily" {
		j, _ := json.Marshal(Schedule{Type: "daily"})
		return ValidateScheduleResult{Ok: true, Schedule: j}
	}
	if typ == "weekdays" {
		daysRaw, ok := m["days"].([]any)
		if !ok || len(daysRaw) == 0 {
			return ValidateScheduleResult{Ok: false, Error: "Weekday schedule requires at least one day"}
		}
		seen := map[int]bool{}
		var days []int
		for _, d := range daysRaw {
			var n int
			switch v := d.(type) {
			case float64:
				n = int(v)
			case int:
				n = v
			default:
				continue
			}
			if n >= 1 && n <= 7 && !seen[n] {
				days = append(days, n)
				seen[n] = true
			}
		}
		if len(days) == 0 {
			return ValidateScheduleResult{Ok: false, Error: "Invalid weekday values (must be 1-7)"}
		}
		j, _ := json.Marshal(Schedule{Type: "weekdays", Days: days})
		return ValidateScheduleResult{Ok: true, Schedule: j}
	}

	return ValidateScheduleResult{Ok: false, Error: "Invalid schedule type"}
}

var timeRe = regexp.MustCompile(`^(\d{1,2}):(\d{2})$`)

func ValidateTimeOfDay(raw string) *string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	m := timeRe.FindStringSubmatch(trimmed)
	if m == nil {
		return nil
	}
	h, _ := strconv.Atoi(m[1])
	min, _ := strconv.Atoi(m[2])
	if h < 0 || h > 23 || min < 0 || min > 59 {
		return nil
	}
	result := fmt.Sprintf("%02d:%02d", h, min)
	return &result
}
