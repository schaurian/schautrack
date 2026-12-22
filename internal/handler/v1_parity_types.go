package handler

import "time"

// The v1 parity contract (docs/plans/schautrack-app-parity.md, task B1): the
// DTOs the native app needs so that everything the web UI can do is reachable
// over /api/v1. B1 writes the types, the routes and the spec; the handlers
// behind the new routes answer 501 not-implemented until B2/B3 fill them in.
// internal/openapi/spec.go describes each of these, and the contract tests
// (v1_parity_spec_test.go) hold the Go tags and the spec to each other.

// --- GET /me additions ------------------------------------------------------

// v1MacroSet carries one value per goal-bearing metric. The keys are the
// service.MacroGoalModes keys: calories plus service.MacroKeys.
type v1MacroSet[T any] struct {
	Calories T `json:"calories"`
	Protein  T `json:"protein"`
	Carbs    T `json:"carbs"`
	Fat      T `json:"fat"`
	Fiber    T `json:"fiber"`
	Sugar    T `json:"sugar"`
}

// v1AIUsage is the account's AI-estimate allowance for today.
type v1AIUsage struct {
	UsedToday  int  `json:"used_today"`
	DailyLimit *int `json:"daily_limit"` // nil = unlimited
	Remaining  *int `json:"remaining"`   // nil = unlimited

	// Provider names the company a food photo is sent to ("OpenAI", …), for
	// the disclosure line next to the photo picker; nil = none configured.
	Provider *string `json:"provider"`
	// PhotoConsent: the user agreed to send photos to THIS provider (PATCH
	// /me ai_photo_consent). Clients ask before the first estimate while false.
	PhotoConsent bool `json:"photo_consent"`
}

// --- PATCH /me additions ----------------------------------------------------

// v1MacroPatch is the per-metric PATCH body. Every leaf is Optional, so an
// explicit null ("clear this goal") is distinguishable from an absent key
// ("leave it alone") — CLAUDE.md, Public API invariant 7.
type v1MacroPatch[T any] struct {
	Calories Optional[T] `json:"calories"`
	Protein  Optional[T] `json:"protein"`
	Carbs    Optional[T] `json:"carbs"`
	Fat      Optional[T] `json:"fat"`
	Fiber    Optional[T] `json:"fiber"`
	Sugar    Optional[T] `json:"sugar"`
}

// v1FeaturesPatch toggles the per-account opt-ins GET /me reports under
// `features`. Plain pointers: none of them is nullable.
type v1FeaturesPatch struct {
	Todos   *bool `json:"todos" v1:"nonnull"`
	Notes   *bool `json:"notes" v1:"nonnull"`
	BodyFat *bool `json:"body_fat" v1:"nonnull"`
}

// --- GET /days ----------------------------------------------------------------

// v1DayStat is one day of the calendar strip: the totals and the status dot.
type v1DayStat struct {
	Date       string         `json:"date"`
	Calories   int            `json:"calories"`
	Macros     map[string]int `json:"macros"` // protein,carbs,fat,fiber,sugar grams
	EntryCount int            `json:"entry_count"`
	Status     string         `json:"status"` // none|zero|under|pending|over|over_threshold (buildDailyStats vocabulary)
	Reason     *v1DotReason   `json:"reason"` // set only for over / over_threshold
	Goals      []v1DayGoal    `json:"goals"`  // one per goal the account sets, calories first
}

// v1DayGoal is one goal on one day: the metric's total, its goal and mode,
// and its own status.
type v1DayGoal struct {
	Metric string `json:"metric"` // calories|protein|carbs|fat|fiber|sugar
	Total  int    `json:"total"`
	Goal   int    `json:"goal"`
	Mode   string `json:"mode"`   // limit|target
	Status string `json:"status"` // zero|pending|under|over|over_threshold
}

// v1DotReason names the metric that decided an over / over_threshold dot.
type v1DotReason struct {
	Metric string `json:"metric"` // calories|protein|carbs|fat|fiber|sugar
	Total  int    `json:"total"`
	Goal   int    `json:"goal"`
	Mode   string `json:"mode"`
}

// v1Days is the GET /days response.
type v1Days struct {
	Data      []v1DayStat `json:"data"` // ascending by date, one row per day in [from, to]
	Goal      *int        `json:"goal"` // the TARGET user's calorie goal
	Threshold int         `json:"threshold"`
}

// --- Links --------------------------------------------------------------------

// v1LinkRequest is a pending link request, incoming or outgoing.
type v1LinkRequest struct {
	ID        int       `json:"id"`
	Email     string    `json:"email"`
	CreatedAt time.Time `json:"created_at"`
}

// v1PendingLinks groups the pending requests by direction.
type v1PendingLinks struct {
	Incoming []v1LinkRequest `json:"incoming"`
	Outgoing []v1LinkRequest `json:"outgoing"`
}

// v1LinkList is the GET /links response: the accepted links as before, plus the
// pending requests and the slot count the app needs to render Sharing.
type v1LinkList struct {
	Data           []v1Link       `json:"data"`
	Pending        v1PendingLinks `json:"pending"`
	MaxLinks       int            `json:"max_links"`
	AvailableSlots int            `json:"available_slots"`
}

// v1LinkRequestCreate is the POST /link-requests body.
type v1LinkRequestCreate struct {
	Email string `json:"email"`
}

// v1SharesPatch is what the caller shares with the other side. Absent keys are
// left alone. SavedFoods uses the service.ShareCategories key "savedfoods".
type v1SharesPatch struct {
	Nutrition  *bool `json:"nutrition" v1:"nonnull"`
	Weight     *bool `json:"weight" v1:"nonnull"`
	Todos      *bool `json:"todos" v1:"nonnull"`
	Notes      *bool `json:"notes" v1:"nonnull"`
	SavedFoods *bool `json:"savedfoods" v1:"nonnull"`
}

// v1LinkPatch is the PATCH /links/{user_id} body.
type v1LinkPatch struct {
	Label        Optional[string] `json:"label"` // null clears; at most 120 characters, the session handler's limit
	SharesToThem *v1SharesPatch   `json:"shares_to_them" v1:"nonnull"`
}

// --- Plan writes --------------------------------------------------------------

// v1PlanMetrics is the PUT /plan/metrics body. PUT replaces all four; absent ==
// null == cleared.
type v1PlanMetrics struct {
	HeightCm      *float64 `json:"height_cm"`
	BirthYear     *int     `json:"birth_year"`
	Sex           *string  `json:"sex"`
	ActivityLevel *string  `json:"activity_level"`
}

// v1PlanGoal is the PUT /plan/goal body: the same fields and units as the
// session PUT /api/plan/goal the web sends. Weights are in the account's unit.
type v1PlanGoal struct {
	TargetWeight float64  `json:"target_weight"`
	PaceMode     string   `json:"pace_mode"` // rate|date
	RatePerWeek  *float64 `json:"rate_per_week"`
	TargetDate   *string  `json:"target_date"`
}

// v1AppliedBudget is the POST /plan/goal/apply-budget response: the calorie
// goal the plan's budget was written to.
type v1AppliedBudget struct {
	Budget int `json:"budget"`
}
