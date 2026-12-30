package model

import (
	"encoding/json"
	"time"
)

// GetTimezone returns the user's stored timezone, or "" when none is stored or
// the stored name is not a zone the server can load. Callers then fall back
// (client zone, then UTC) exactly as for a user without one, instead of
// handing an unloadable name to the client — where Intl throws on it — and to
// FormatDateInTz, which quietly counts days in UTC.
func (u *User) GetTimezone() string {
	if u.Timezone == nil || *u.Timezone == "" || *u.Timezone == "Local" {
		return ""
	}
	if _, err := time.LoadLocation(*u.Timezone); err != nil {
		return ""
	}
	return *u.Timezone
}

type User struct {
	ID                  int             `json:"id"`
	Email               string          `json:"email"`
	PasswordHash        string          `json:"-"`
	DailyGoal           *int            `json:"daily_goal,omitempty"`
	TOTPSecret          *string         `json:"-"`
	TOTPEnabled         bool            `json:"totp_enabled"`
	EmailVerified       bool            `json:"email_verified"`
	CreatedAt           time.Time       `json:"created_at"`
	Timezone            *string         `json:"timezone"`
	WeightUnit          string          `json:"weight_unit"`
	TimezoneManual      bool            `json:"timezone_manual"`
	Language            *string         `json:"language"`
	WeekStart           *string         `json:"week_start"` // "monday" | "sunday" | "saturday"; nil = Automatic (locale)
	TodosEnabled        bool            `json:"todos_enabled"`
	NotesEnabled        bool            `json:"notes_enabled"`
	BodyFatEnabled      bool            `json:"body_fat_enabled"`
	OnboardedAt         *time.Time      `json:"onboarding_completed_at,omitempty"`
	PreferredAIProvider *string         `json:"preferred_ai_provider"`
	AIKey               *string         `json:"-"`
	AIEndpoint          *string         `json:"ai_endpoint,omitempty"`
	AIModel             *string         `json:"ai_model,omitempty"`
	AIDailyLimit        *int            `json:"ai_daily_limit,omitempty"`
	AIKeyLast4          *string         `json:"ai_key_last4,omitempty"`
	MacrosEnabled       json.RawMessage `json:"macros_enabled"`
	MacroGoals          json.RawMessage `json:"macro_goals"`
	GoalThreshold       int             `json:"goal_threshold"`
	HeightCm            *float64        `json:"height_cm,omitempty"`
	BirthYear           *int            `json:"birth_year,omitempty"`
	Sex                 *string         `json:"sex,omitempty"`
	ActivityLevel       *string         `json:"activity_level,omitempty"`
	TodaySections       json.RawMessage `json:"-"` // users.today_sections; read through service.NormalizeTodaySections
	AIPhotoConsent      *string         `json:"-"` // provider key the user agreed to send food photos to; nil = never asked
}

type CalorieEntry struct {
	ID        int       `json:"id"`
	UserID    int       `json:"user_id"`
	EntryDate string    `json:"entry_date"`
	Amount    int       `json:"amount"`
	EntryName *string   `json:"entry_name"`
	CreatedAt time.Time `json:"created_at"`
	ProteinG  *int      `json:"protein_g,omitempty"`
	CarbsG    *int      `json:"carbs_g,omitempty"`
	FatG      *int      `json:"fat_g,omitempty"`
	FiberG    *int      `json:"fiber_g,omitempty"`
	SugarG    *int      `json:"sugar_g,omitempty"`
}

type WeightEntry struct {
	ID        int       `json:"id"`
	UserID    int       `json:"user_id"`
	EntryDate string    `json:"entry_date"`
	Weight    float64   `json:"weight"`
	BodyFat   *float64  `json:"body_fat"` // percent, nil when not measured
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type WeightGoal struct {
	ID           int     `json:"id"`
	UserID       int     `json:"user_id"`
	StartWeight  float64 `json:"start_weight"`
	StartDate    string  `json:"start_date"`
	TargetWeight float64 `json:"target_weight"`
	PaceMode     string  `json:"pace_mode"` // "rate" | "date"
	// Wire name is rate_per_week: the value is in the ACCOUNT's unit, so
	// "kg" in the JSON was a lie for every lb account (#396). The Go field
	// and the column keep their names — those really are the kg-era
	// identifiers, and renaming a column is a migration this does not need.
	RateKgPerWeek *float64   `json:"rate_per_week,omitempty"`
	TargetDate    *string    `json:"target_date,omitempty"`
	ActivityLevel *string    `json:"activity_level,omitempty"`
	Status        string     `json:"status"`
	AchievedAt    *time.Time `json:"achieved_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

type AccountLink struct {
	ID             int       `json:"id"`
	RequesterID    int       `json:"requester_id"`
	TargetID       int       `json:"target_id"`
	Status         string    `json:"status"`
	RequesterLabel *string   `json:"requester_label,omitempty"`
	TargetLabel    *string   `json:"target_label,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type Todo struct {
	ID        int             `json:"id"`
	UserID    int             `json:"user_id"`
	Name      string          `json:"name"`
	Schedule  json.RawMessage `json:"schedule"`
	TimeOfDay *string         `json:"time_of_day"`
	SortOrder int             `json:"sort_order"`
	Archived  bool            `json:"archived"`
	CreatedAt time.Time       `json:"created_at"`
}

type TodoCompletion struct {
	ID             int    `json:"id"`
	TodoID         int    `json:"todo_id"`
	UserID         int    `json:"user_id"`
	CompletionDate string `json:"completion_date"`
}

type SavedFood struct {
	ID         int        `json:"id"`
	UserID     int        `json:"user_id"`
	Name       string     `json:"name"`
	Emoji      *string    `json:"emoji,omitempty"`
	Amount     *int       `json:"amount,omitempty"`
	ProteinG   *int       `json:"protein_g,omitempty"`
	CarbsG     *int       `json:"carbs_g,omitempty"`
	FatG       *int       `json:"fat_g,omitempty"`
	FiberG     *int       `json:"fiber_g,omitempty"`
	SugarG     *int       `json:"sugar_g,omitempty"`
	UseCount   int        `json:"use_count"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

type AdminSetting struct {
	Key       string    `json:"key"`
	Value     *string   `json:"value"`
	UpdatedAt time.Time `json:"updated_at"`
}
