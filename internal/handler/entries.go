package handler

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/errgroup"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

// EntriesHandler holds deps for entry routes.
type EntriesHandler struct {
	Pool     *pgxpool.Pool
	Broker   *sse.Broker
	Cfg      *config.Config
	Settings *database.SettingsCache
}

// AIProviderKey is the provider ("openai", "claude", "gemini", "ollama") a
// photo estimate for user would go to: the operator's setting wins over the
// user's preference, as in AIHandler.Estimate. "" = none configured.
func (h *EntriesHandler) AIProviderKey(r *http.Request, user *model.User) string {
	return effectiveAIProvider(r, h.Settings, user)
}

// effectiveAIProvider is the provider photos go to for user: the admin's
// global setting wins over the user's preference; "" when neither is set.
func effectiveAIProvider(r *http.Request, settings *database.SettingsCache, user *model.User) string {
	globalProvider := settings.GetEffectiveSetting(r.Context(), "ai_provider", os.Getenv("AI_PROVIDER"))
	if globalProvider.Value != nil && *globalProvider.Value != "" {
		return *globalProvider.Value
	}
	if user.PreferredAIProvider != nil && *user.PreferredAIProvider != "" {
		return *user.PreferredAIProvider
	}
	return ""
}

// aiProviderDisplayName names the company a photo is sent to, for the
// disclosure line every client shows next to the photo picker.
func aiProviderDisplayName(key string) *string {
	if key == "" {
		return nil
	}
	names := map[string]string{"openai": "OpenAI", "claude": "Anthropic", "gemini": "Google Gemini", "ollama": "Ollama"}
	name := names[key]
	if name == "" {
		name = key
	}
	return &name
}

// aiPhotoConsentName names the provider the user agreed to send photos to,
// or nil when there is no consent for the provider in force (none on file,
// or the provider has changed since, which voids it).
func aiPhotoConsentName(user *model.User, provider string) *string {
	if !aiPhotoConsented(user, provider) {
		return nil
	}
	return aiProviderDisplayName(provider)
}

// aiPhotoConsented reports whether user agreed to send photos to provider.
// Consent given for one provider does not cover another.
func aiPhotoConsented(user *model.User, provider string) bool {
	return provider != "" && user.AIPhotoConsent != nil && *user.AIPhotoConsent == provider
}

func (h *EntriesHandler) getAIProviderName(r *http.Request, user *model.User) *string {
	return aiProviderDisplayName(h.AIProviderKey(r, user))
}

func (h *EntriesHandler) isBarcodeEnabled(ctx context.Context) bool {
	return barcodeEnabled(ctx, h.Settings)
}

// Dashboard handles GET /api/dashboard
func (h *EntriesHandler) Dashboard(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	userTz := getUserTimezone(r, user)
	todayStrTz := service.FormatDateInTz(time.Now(), userTz)

	requestedRange, _ := strconv.Atoi(r.URL.Query().Get("range"))
	requestedDays := DefaultRangeDays
	ignoreCustomRange := false
	if requestedRange >= 7 {
		requestedDays = min(max(requestedRange, 7), MaxHistoryDays)
		ignoreCustomRange = true
	}

	var startParam, endParam string
	if !ignoreCustomRange {
		startParam = r.URL.Query().Get("start")
		endParam = r.URL.Query().Get("end")
	}
	startDate, endDate := sanitizeDateRange(startParam, endParam, requestedDays, userTz)
	dayOptions := service.BuildDayOptionsBetween(startDate, endDate, MaxHistoryDays)
	if len(dayOptions) == 0 {
		dayOptions = []string{todayStrTz}
	}
	oldest := dayOptions[len(dayOptions)-1]
	newest := dayOptions[0]
	todayStr := service.FormatDateInTz(time.Now(), userTz)

	requestedDate := strings.TrimSpace(r.URL.Query().Get("day"))
	selectedDate := newest
	if service.ContainsString(dayOptions, requestedDate) {
		selectedDate = requestedDate
	} else if service.ContainsString(dayOptions, todayStr) {
		selectedDate = todayStr
	}

	mu := service.ParseMacroUser(user.MacrosEnabled, user.MacroGoals, user.DailyGoal, user.GoalThreshold)
	macroModes := service.GetMacroModes(mu)
	enabledMacros := service.GetEnabledMacros(mu)
	macroGoals := service.GetMacroGoals(mu)
	dailyGoal := service.GetCalorieGoal(mu)

	// Resolve AI availability up front (user key / global settings — no DB round
	// trip) so the usage lookup can join the concurrent batch below.
	hasAiEnabled, usingGlobalKey := h.aiKeyState(r.Context(), user)

	// The viewer's own dashboard data is a set of independent reads over the same
	// user; run them concurrently (the linked-user views below already are). Only
	// the totals scan is fatal — the rest degrade to empty/zero exactly like the
	// previous sequential `_`-swallowed calls did.
	var (
		totalsByDate    map[string]int
		macroTotalsAll  map[string]map[string]int
		entries         []map[string]any
		acceptedLinks   []service.LinkUser
		weightEntry     *service.WeightResult
		lastWeightEntry *service.WeightResult
		aiUsedToday     int
	)
	g, gctx := errgroup.WithContext(r.Context())
	g.Go(func() error {
		var err error
		totalsByDate, macroTotalsAll, err = getTotalsAndMacrosByDate(gctx, h.Pool, user.ID, oldest, newest)
		return err
	})
	g.Go(func() error {
		entries = getEntriesForDate(r, h.Pool, user.ID, selectedDate, enabledMacros, userTz)
		return nil
	})
	g.Go(func() error {
		acceptedLinks, _ = service.GetAcceptedLinkUsers(gctx, h.Pool, user.ID)
		return nil
	})
	g.Go(func() error {
		weightEntry, _ = service.GetWeightEntry(gctx, h.Pool, user.ID, selectedDate)
		return nil
	})
	g.Go(func() error {
		lastWeightEntry, _ = service.GetLastWeightEntry(gctx, h.Pool, user.ID, selectedDate)
		return nil
	})
	if hasAiEnabled {
		g.Go(func() error {
			aiUsedToday, _ = service.GetAIUsageToday(gctx, h.Pool, user.ID, aiUsageDay(r, user))
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		slog.Error("dashboard: failed to load calorie totals", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to load entries")
		return
	}

	todayTotal := totalsByDate[todayStr]
	// Only expose macro totals downstream when macros are enabled, preserving the
	// prior behaviour where macroTotalsByDate stayed nil (so todayMacroTotals and
	// the JSON payload are identical for macro-disabled users).
	var macroTotalsByDate map[string]map[string]int
	if len(enabledMacros) > 0 {
		macroTotalsByDate = macroTotalsAll
	}
	todayMacroTotals := map[string]int{}
	if macroTotalsByDate != nil {
		if t, ok := macroTotalsByDate[todayStr]; ok {
			todayMacroTotals = t
		}
	}

	dailyStats := buildDailyStats(dayOptions, totalsByDate, dailyGoal, enabledMacros, macroGoals, macroModes, macroTotalsByDate, mu.GoalThreshold, todayStr)

	caloriesEnabled := true
	if v, ok := mu.MacrosEnabled["calories"]; ok && v == false {
		caloriesEnabled = false
	}
	autoCalcCalories := service.IsAutoCalcCalories(mu)

	var calorieStatus service.MacroStatus
	if caloriesEnabled {
		calorieStatus = service.ComputeDayStatus(todayTotal, dailyGoal, macroModes["calories"], mu.GoalThreshold, false)
	}

	goalStatus := "unset"
	var goalDelta *int
	if dailyGoal != nil {
		if todayTotal <= *dailyGoal {
			goalStatus = "under"
		} else {
			s := service.ComputeMacroStatus(todayTotal, dailyGoal, "limit", mu.GoalThreshold)
			if s.StatusClass == "macro-stat--danger" {
				goalStatus = "over_threshold"
			} else {
				goalStatus = "over"
			}
		}
		d := intAbs(*dailyGoal - todayTotal)
		goalDelta = &d
	}

	// Macro statuses
	macroStatuses := map[string]service.MacroStatus{}
	for _, key := range enabledMacros {
		total := todayMacroTotals[key]
		goal, ok := macroGoals[key]
		var goalPtr *int
		if ok {
			goalPtr = &goal
		}
		macroStatuses[key] = service.ComputeDayStatus(total, goalPtr, macroModes[key], mu.GoalThreshold, false)
	}

	// Weight
	var viewWeight any
	if weightEntry != nil {
		timeFormatted := service.FormatTimeInTz(weightEntry.UpdatedAt, userTz)
		viewWeight = map[string]any{
			"id": weightEntry.ID, "entry_date": weightEntry.Date, "weight": weightEntry.Weight,
			"body_fat":   weightEntry.BodyFat,
			"created_at": weightEntry.CreatedAt, "updated_at": weightEntry.UpdatedAt,
			"timeFormatted": timeFormatted,
		}
	}

	// Shared views
	sharedViews := []any{
		map[string]any{
			"userId": user.ID, "email": user.Email, "label": "You", "isSelf": true,
			"dailyGoal": dailyGoal, "goalThreshold": mu.GoalThreshold,
			"dailyStats": dailyStats, "todayStr": todayStrTz,
			"shares": map[string]bool{
				service.ShareNutrition: true, service.ShareWeight: true,
				service.ShareTodos: true, service.ShareNotes: true,
			},
		},
	}
	// Linked friends' strips. Their totals come from ONE grouped scan over the
	// viewer's range for every friend who shares nutrition (getDayRollups), not
	// a query per friend. A friend's strip reads only the dates up to their own
	// today, a subset of that range, so the extra days in the scan are unused.
	type linkPlan struct {
		link       service.LinkUser
		dayOptions []string
		today      string
	}
	plans := make([]linkPlan, 0, len(acceptedLinks))
	var nutritionUserIDs []int
	for _, link := range acceptedLinks {
		linkTodayStr := service.FormatDateInTz(time.Now(), link.Timezone)
		var linkDayOptions []string
		for _, d := range dayOptions {
			if d <= linkTodayStr {
				linkDayOptions = append(linkDayOptions, d)
			}
		}
		if len(linkDayOptions) == 0 {
			continue
		}
		shares := link.SharesToMe
		// Omit the card entirely if the friend shares nothing with us.
		if !shares[service.ShareNutrition] && !shares[service.ShareWeight] &&
			!shares[service.ShareTodos] && !shares[service.ShareNotes] {
			continue
		}
		plans = append(plans, linkPlan{link: link, dayOptions: linkDayOptions, today: linkTodayStr})
		if shares[service.ShareNutrition] {
			nutritionUserIDs = append(nutritionUserIDs, link.UserID)
		}
	}
	var linkRollups map[int]dayRollup
	var linkRollupErr error
	if len(nutritionUserIDs) > 0 {
		linkRollups, linkRollupErr = getDayRollups(r.Context(), h.Pool, nutritionUserIDs, oldest, newest)
		if linkRollupErr != nil {
			slog.Error("dashboard: failed to load linked users' calorie totals", "error", linkRollupErr, "linkUserIds", nutritionUserIDs)
		}
	}
	for _, p := range plans {
		link, shares := p.link, p.link.SharesToMe
		lmu := link.AsMacroUser()
		label := linkViewLabel(link.Email, link.Label)

		// Nutrition dots only when nutrition is shared; otherwise empty.
		// The calorie goal + threshold are nutrition data too — leave them
		// null unless nutrition is shared, so the payload doesn't leak them.
		stats := []dailyStat{}
		var dailyGoalOut, goalThresholdOut any
		if shares[service.ShareNutrition] {
			if linkRollupErr != nil {
				continue
			}
			roll := linkRollups[link.UserID]
			linkGoal := service.GetCalorieGoal(lmu)
			linkEnabledMacros := service.GetEnabledMacros(lmu)
			var linkMacroTotals map[string]map[string]int
			if len(linkEnabledMacros) > 0 {
				linkMacroTotals = roll.macros
			}
			stats = buildDailyStats(p.dayOptions, roll.totals, linkGoal, linkEnabledMacros, service.GetMacroGoals(lmu), service.GetMacroModes(lmu), linkMacroTotals, lmu.GoalThreshold, p.today)
			dailyGoalOut = linkGoal
			goalThresholdOut = lmu.GoalThreshold
		}

		sharedViews = append(sharedViews, map[string]any{
			"linkId": link.LinkID, "userId": link.UserID, "email": link.Email,
			"label": label, "isSelf": false,
			"dailyGoal": dailyGoalOut, "goalThreshold": goalThresholdOut,
			"dailyStats": stats, "todayStr": p.today,
			"shares": shares,
		})
	}

	// Compute AI usage for display. hasAiEnabled/usingGlobalKey were resolved and
	// the usage count (aiUsedToday) was fetched in the concurrent batch above.
	var aiUsage any
	if hasAiEnabled {
		usedToday := aiUsedToday
		dailyLimit := h.aiDailyLimit(r.Context(), user, usingGlobalKey)
		remaining := dailyLimit - usedToday
		if dailyLimit == 0 || remaining < 0 {
			remaining = 0
		}
		aiUsage = map[string]any{
			"used": usedToday, "limit": dailyLimit, "remaining": remaining,
		}
	}

	// GetTimezone drops a stored name the server cannot load, so a bad
	// value reads as the UTC actually in force (and a Settings save fixes it).
	tz := user.GetTimezone()
	if tz == "" {
		tz = "UTC"
	}

	var macrosEnabledAny, macroGoalsAny any
	// Decoding a json/jsonb column this process wrote. A NULL or empty column
	// yields an error and leaves the destination at its zero value, which is
	// exactly the intended fallback (an unset setting reads as empty), so the
	// error is discarded deliberately rather than by omission.
	_ = json.Unmarshal(user.MacrosEnabled, &macrosEnabledAny)
	_ = json.Unmarshal(user.MacroGoals, &macroGoalsAny)
	if macrosEnabledAny == nil {
		macrosEnabledAny = map[string]any{}
	}
	if macroGoalsAny == nil {
		macroGoalsAny = map[string]any{}
	}

	rangePreset := requestedDays
	if r.URL.Query().Get("start") != "" || r.URL.Query().Get("end") != "" {
		rangePreset = 0
	}

	JSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id": user.ID, "email": user.Email, "timezone": tz,
			"weightUnit": user.WeightUnit, "dailyGoal": user.DailyGoal,
			"totpEnabled": user.TOTPEnabled, "macrosEnabled": macrosEnabledAny,
			"macroGoals": macroGoalsAny, "goalThreshold": mu.GoalThreshold,
			"preferredAiProvider": user.PreferredAIProvider,
			"hasAiKey":            user.AIKey != nil && *user.AIKey != "",
			"aiModel":             user.AIModel, "aiDailyLimit": user.AIDailyLimit,
			"todosEnabled": user.TodosEnabled,
		},
		"dailyGoal": dailyGoal, "todayTotal": todayTotal,
		"goalStatus": goalStatus, "goalDelta": goalDelta,
		"dailyStats": dailyStats, "dayOptions": dayOptions, "selectedDate": selectedDate,
		"recentEntries": entries, "sharedViews": sharedViews,
		"weightUnit": user.WeightUnit, "timeZone": userTz, "todayStr": todayStrTz,
		"range":       map[string]any{"start": oldest, "end": newest, "days": len(dayOptions), "preset": nilInt(rangePreset)},
		"weightEntry": viewWeight, "lastWeightEntry": lastWeightEntry,
		"hasAiEnabled": hasAiEnabled, "aiUsage": aiUsage, "aiProviderName": h.getAIProviderName(r, user),
		"aiPhotoConsent":  aiPhotoConsented(user, h.AIProviderKey(r, user)),
		"barcodeEnabled":  h.isBarcodeEnabled(r.Context()),
		"caloriesEnabled": caloriesEnabled, "autoCalcCalories": autoCalcCalories,
		"enabledMacros": enabledMacros, "macroGoals": macroGoals,
		"todayMacroTotals": todayMacroTotals, "macroLabels": service.MacroLabels,
		"macroModes": macroModes, "macroStatuses": macroStatuses, "calorieStatus": calorieStatus,
	})
}

// aiKeyState reports whether the account can run an AI estimate at all, and
// whether it would run on the operator's global key rather than its own. It
// answers from resolveUserAI, the estimate handler's own preconditions, so the
// dashboard never offers an estimate the endpoint then refuses (a personal key
// with no provider chosen used to count as enabled) and never hides one it
// would serve (keyless ollama used to count as disabled).
func (h *EntriesHandler) aiKeyState(ctx context.Context, user *model.User) (enabled, usingGlobalKey bool) {
	var encryptSecret string
	if h.Cfg != nil {
		encryptSecret = h.Cfg.AIKeyEncryptSecret
	}
	setup, problem := resolveUserAI(ctx, h.Settings, encryptSecret, user)
	if problem != "" {
		return false, false
	}
	return true, setup.UsingGlobalKey
}

// aiDailyLimit is the daily estimate cap as the dashboard has always read it:
// the operator's ai_daily_limit when the global key pays, the account's own
// limit otherwise. 0 (or anything unparseable) means no cap.
func (h *EntriesHandler) aiDailyLimit(ctx context.Context, user *model.User, usingGlobalKey bool) int {
	var dailyLimit int
	if usingGlobalKey {
		dailyLimitSetting := h.Settings.GetEffectiveSetting(ctx, "ai_daily_limit", os.Getenv("AI_DAILY_LIMIT"))
		if dailyLimitSetting.Value != nil {
			dailyLimit, _ = strconv.Atoi(*dailyLimitSetting.Value)
		}
	} else if user.AIDailyLimit != nil {
		dailyLimit = *user.AIDailyLimit
	}
	return dailyLimit
}

// AIUsageV1 is the account's AI-estimate allowance for GET /api/v1/me, built
// from the same three reads as the dashboard's aiUsage (aiKeyState,
// GetAIUsageToday on aiUsageDay, aiDailyLimit), so the app and the web show
// the same numbers.
//
// The v1 shape differs on purpose where the dashboard's is ambiguous: a cap of
// 0 or less is no cap, reported as null (the estimate handler enforces only a
// positive cap), and an account with no key to estimate with gets a cap of 0
// and nothing remaining, so a client never offers an estimate that must fail.
func (h *EntriesHandler) AIUsageV1(r *http.Request, user *model.User) (v1AIUsage, error) {
	provider := h.AIProviderKey(r, user)
	enabled, usingGlobalKey := h.aiKeyState(r.Context(), user)
	if !enabled {
		zero := 0
		return v1AIUsage{UsedToday: 0, DailyLimit: &zero, Remaining: &zero,
			Provider: aiProviderDisplayName(provider), PhotoConsent: aiPhotoConsented(user, provider)}, nil
	}
	used, err := service.GetAIUsageToday(r.Context(), h.Pool, user.ID, aiUsageDay(r, user))
	if err != nil {
		return v1AIUsage{}, err
	}
	out := v1AIUsage{UsedToday: used, Provider: aiProviderDisplayName(provider), PhotoConsent: aiPhotoConsented(user, provider)}
	if limit := h.aiDailyLimit(r.Context(), user, usingGlobalKey); limit > 0 {
		remaining := max(limit-used, 0)
		out.DailyLimit, out.Remaining = &limit, &remaining
	}
	return out, nil
}

// DayEntries handles GET /entries/day
func (h *EntriesHandler) DayEntries(w http.ResponseWriter, r *http.Request) {
	dateStr := strings.TrimSpace(r.URL.Query().Get("date"))
	if !isValidDate(dateStr) {
		ErrorJSON(w, http.StatusBadRequest, "Invalid date")
		return
	}

	user := middleware.GetCurrentUser(r)
	targetUser := middleware.GetTargetUser(r)
	if targetUser == nil {
		targetUser = user
	}
	targetUserID := targetUser.ID

	// Use viewer's tz for self, target's tz for linked users
	displayTz := getUserTimezone(r, user)
	if targetUserID != user.ID {
		displayTz = targetUser.GetTimezone()
		if displayTz == "" {
			displayTz = "UTC"
		}
	}

	enabledMacros := service.GetEnabledMacros(service.ParseMacroUser(targetUser.MacrosEnabled, targetUser.MacroGoals, targetUser.DailyGoal, targetUser.GoalThreshold))
	entries := getEntriesForDate(r, h.Pool, targetUserID, dateStr, enabledMacros, displayTz)

	JSON(w, http.StatusOK, map[string]any{"ok": true, "date": dateStr, "entries": entries})
}

// Overview handles GET /overview
func (h *EntriesHandler) Overview(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	targetUser := middleware.GetTargetUser(r)
	if targetUser == nil {
		targetUser = user
	}
	targetUserID := targetUser.ID
	mu := service.ParseMacroUser(targetUser.MacrosEnabled, targetUser.MacroGoals, targetUser.DailyGoal, targetUser.GoalThreshold)
	viewerTz := getUserTimezone(r, user)
	targetTz := targetUser.GetTimezone()
	if targetTz == "" {
		targetTz = viewerTz
	}

	requestedRange, _ := strconv.Atoi(r.URL.Query().Get("range"))
	rangeDays := DefaultRangeDays
	if requestedRange >= 7 {
		rangeDays = min(max(requestedRange, 7), MaxHistoryDays)
	}

	// The range is the TARGET's calendar, like todayStrTz below: clamped to
	// the viewer's today, a friend whose zone is ahead never had their own
	// today loaded, and todayTotal read 0 however much they had logged.
	startDate, endDate := sanitizeDateRange(r.URL.Query().Get("start"), r.URL.Query().Get("end"), rangeDays, targetTz)
	dayOptions := service.BuildDayOptionsBetween(startDate, endDate, MaxHistoryDays)
	if len(dayOptions) == 0 {
		dayOptions = []string{service.FormatDateInTz(time.Now(), targetTz)}
	}
	oldest := dayOptions[len(dayOptions)-1]
	newest := dayOptions[0]
	todayStrTz := service.FormatDateInTz(time.Now(), targetTz)

	dailyGoal := service.GetCalorieGoal(mu)
	// One grouped scan for the calorie and the macro totals (they used to be
	// two scans of the same rows).
	totalsByDate, macroTotalsAll, err := getTotalsAndMacrosByDate(r.Context(), h.Pool, targetUserID, oldest, newest)
	if err != nil {
		slog.Error("overview: failed to load calorie totals", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to load entries")
		return
	}
	todayTotal := totalsByDate[todayStrTz]
	if todayStrTz < oldest || todayStrTz > newest {
		// An explicit start/end that leaves today out still reports today.
		todayTotals, err := getTotalsByDate(r, h.Pool, targetUserID, todayStrTz, todayStrTz)
		if err != nil {
			slog.Error("overview: failed to load today's total", "error", err)
			ErrorJSON(w, http.StatusInternalServerError, "Failed to load entries")
			return
		}
		todayTotal = todayTotals[todayStrTz]
	}
	threshold := mu.GoalThreshold
	enabledMacros := service.GetEnabledMacros(mu)
	macroGoals := service.GetMacroGoals(mu)
	macroModes := service.GetMacroModes(mu)
	var macroTotalsByDate map[string]map[string]int
	if len(enabledMacros) > 0 {
		macroTotalsByDate = macroTotalsAll
	}

	dailyStats := buildDailyStats(dayOptions, totalsByDate, dailyGoal, enabledMacros, macroGoals, macroModes, macroTotalsByDate, threshold, todayStrTz)

	goalStatus := "unset"
	var goalDelta *int
	if dailyGoal != nil {
		if todayTotal <= *dailyGoal {
			goalStatus = "under"
		} else {
			s := service.ComputeMacroStatus(todayTotal, dailyGoal, "limit", threshold)
			if s.StatusClass == "macro-stat--danger" {
				goalStatus = "over_threshold"
			} else {
				goalStatus = "over"
			}
		}
		d := intAbs(*dailyGoal - todayTotal)
		goalDelta = &d
	}

	JSON(w, http.StatusOK, map[string]any{
		"ok": true, "userId": targetUserID,
		"dailyGoal": dailyGoal, "goalThreshold": threshold,
		"todayTotal": todayTotal, "todayStr": todayStrTz,
		"goalStatus": goalStatus, "goalDelta": goalDelta,
		"dailyStats": dailyStats, "dayOptions": dayOptions,
		"range": map[string]any{"start": oldest, "end": newest},
	})
}
