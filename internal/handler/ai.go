package handler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/middleware"
	"schautrack/internal/service"
)

type AIHandler struct {
	Pool     *pgxpool.Pool
	Cfg      *config.Config
	Settings *database.SettingsCache
}

var (
	imageDataRe      = regexp.MustCompile(`^data:image/\w+;base64,`)
	imageMediaTypeRe = regexp.MustCompile(`^data:(image/\w+);base64,`)
)

const (
	// maxImageBase64Bytes is the largest accepted base64 image payload:
	// 14MB of base64 is roughly 10MB of raw image data (~1.37x blowup).
	maxImageBase64Bytes = 14 * 1024 * 1024
	// maxAIRequestBytes bounds the AI estimate JSON body. It must fit the
	// 14MB base64 image plus JSON overhead and matches the global 15MB
	// body cap set in cmd/server/main.go.
	maxAIRequestBytes = 15 << 20
	// maxAIContextChars bounds the optional free-text hint, in characters. It
	// is pasted into the provider prompt, so without a cap one request could
	// carry megabytes of text — billed per token on the operator's global key
	// while counting as a single request against the daily limit. Matches the
	// client input's maxLength.
	maxAIContextChars = 200
	// maxAIDescriptionChars bounds a description sent without a photo, where
	// the text is the whole meal ("two eggs, a slice of rye bread with butter,
	// black coffee", often dictated) rather than a hint. Larger than the hint
	// for that reason, and capped for the same one: about 250 tokens at most,
	// still one request against the daily limit.
	maxAIDescriptionChars = 1000
)

// aiConfigInputs are the effective global (admin panel / env) and user-level
// AI settings feeding resolveAIConfig. UserKey must already be decrypted.
type aiConfigInputs struct {
	GlobalKey      string
	GlobalEndpoint string
	GlobalModel    string
	UserKey        string
	UserModel      string
}

// resolvedAIConfig is the credential set to use for an AI call.
type resolvedAIConfig struct {
	APIKey         string
	Endpoint       string
	Model          string
	UsingGlobalKey bool
}

// resolveAIConfig implements the documented three-tier key hierarchy: a
// global admin key takes precedence and pins endpoint and model to the global
// config; otherwise the user's personal key applies, with global settings
// filling any gaps. Only a global KEY disables personal keys — a provider-only
// global config must NOT block users from using their own saved key.
func resolveAIConfig(in aiConfigInputs) resolvedAIConfig {
	if in.GlobalKey != "" {
		return resolvedAIConfig{
			APIKey:         in.GlobalKey,
			Endpoint:       in.GlobalEndpoint,
			Model:          in.GlobalModel,
			UsingGlobalKey: true,
		}
	}
	model := in.UserModel
	if model == "" {
		model = in.GlobalModel
	}
	return resolvedAIConfig{
		APIKey:   in.UserKey,
		Endpoint: in.GlobalEndpoint,
		Model:    model,
	}
}

// aiClientErrorMessage maps an AI provider failure to a safe client-facing
// message. It must never include the raw upstream response body or the
// (possibly internal) endpoint URL — those are logged server-side instead.
func aiClientErrorMessage(err error) string {
	var provErr *service.AIProviderError
	if errors.As(err, &provErr) {
		switch provErr.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return "The AI provider rejected the configured API key."
		case http.StatusTooManyRequests:
			return "The AI provider is rate limiting requests. Please try again later."
		}
	}
	return "AI estimation failed, please try again."
}

func settingValue(s database.SettingResult) string {
	if s.Value == nil {
		return ""
	}
	return *s.Value
}

func (h *AIHandler) Estimate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Image   string `json:"image"`
		Context string `json:"context"`
	}
	if err := ReadJSONLimit(w, r, &body, maxAIRequestBytes); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			ErrorJSON(w, http.StatusRequestEntityTooLarge, "Image too large. Maximum size is 10MB.")
			return
		}
		if isReadTimeout(err) {
			ErrorJSON(w, http.StatusRequestTimeout, UploadTimeoutMessage)
			return
		}
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	// A photo (with context as an optional hint), or a description of the
	// meal alone in context. Both go to the provider, so both pass the same
	// consent, quota and limits below.
	body.Context = strings.TrimSpace(body.Context)
	textOnly := body.Image == ""
	if textOnly {
		if body.Context == "" {
			ErrorJSON(w, http.StatusBadRequest, "Describe the meal or add a photo.")
			return
		}
		if utf8.RuneCountInString(body.Context) > maxAIDescriptionChars {
			ErrorJSON(w, http.StatusBadRequest, fmt.Sprintf("Description too long. Maximum %d characters.", maxAIDescriptionChars))
			return
		}
	} else {
		if !imageDataRe.MatchString(body.Image) {
			ErrorJSON(w, http.StatusBadRequest, "Invalid image data")
			return
		}
		if len(body.Image) > maxImageBase64Bytes {
			ErrorJSON(w, http.StatusRequestEntityTooLarge, "Image too large. Maximum size is 10MB.")
			return
		}
		if utf8.RuneCountInString(body.Context) > maxAIContextChars {
			ErrorJSON(w, http.StatusBadRequest, fmt.Sprintf("Context too long. Maximum %d characters.", maxAIContextChars))
			return
		}
	}

	user := middleware.GetCurrentUser(r)
	ctx := r.Context()

	var encryptSecret string
	if h.Cfg != nil {
		encryptSecret = h.Cfg.AIKeyEncryptSecret
	}
	setup, problem := resolveUserAI(ctx, h.Settings, encryptSecret, user)
	if problem != "" {
		ErrorJSON(w, http.StatusBadRequest, problem)
		return
	}
	provider := setup.Provider
	// Consent is per provider and recorded before the first photo or
	// description (POST /api/ai/consent, PATCH /api/v1/me ai_photo_consent).
	// Every client asks for it; this makes it hold for any caller, for a
	// description as much as a photo, and for a provider switched since the
	// consent, which voids it.
	if !aiPhotoConsented(user, provider) {
		JSON(w, http.StatusForbidden, map[string]any{
			"ok":              false,
			"error":           fmt.Sprintf("Agree to send food photos and descriptions to %s before the first estimate.", *aiProviderDisplayName(provider)),
			"consentRequired": true,
		})
		return
	}
	apiKey, endpoint, customModel, usingGlobalKey := setup.APIKey, setup.Endpoint, setup.Model, setup.UsingGlobalKey

	// Extract base64 data and media type (both empty for a description).
	base64Data := imageDataRe.ReplaceAllString(body.Image, "")
	mediaType := ""
	if !textOnly {
		mediaType = "image/jpeg"
		if m := imageMediaTypeRe.FindStringSubmatch(body.Image); len(m) > 1 {
			mediaType = m[1]
		}
	}

	mu := service.ParseMacroUser(user.MacrosEnabled, user.MacroGoals, user.DailyGoal, user.GoalThreshold)
	enabledMacros := service.GetEnabledMacros(mu)
	prompt := buildEstimatePrompt(body.Context)
	if textOnly {
		prompt = buildDescriptionPrompt(body.Context)
	}

	// Resolve the applicable daily limit (0 = unlimited).
	dailyLimit := 0
	if usingGlobalKey {
		dailyLimitSetting := h.Settings.GetEffectiveSetting(ctx, "ai_daily_limit", os.Getenv("AI_DAILY_LIMIT"))
		if dailyLimitSetting.Value != nil {
			if limit, err := strconv.Atoi(*dailyLimitSetting.Value); err == nil && limit > 0 {
				dailyLimit = limit
			}
		}
	} else if user.AIDailyLimit != nil && *user.AIDailyLimit > 0 {
		dailyLimit = *user.AIDailyLimit
	}

	// Reserve the usage slot atomically BEFORE calling the provider so
	// concurrent requests cannot all pass a stale pre-increment check.
	// A reservation that yields no estimation is released again below.
	trackUsage := usingGlobalKey || (user.AIDailyLimit != nil && *user.AIDailyLimit > 0)
	// One day for the reservation and any release: the user's calendar day.
	usageDay := aiUsageDay(r, user)
	reserved := false
	if trackUsage {
		count, err := service.ReserveAIUsage(ctx, h.Pool, user.ID, usageDay)
		if err != nil {
			// Fail closed: without a usage count we must not hand out
			// unmetered AI calls.
			slog.Error("failed to reserve AI usage", "error", err, "userID", user.ID)
			ErrorJSON(w, http.StatusInternalServerError, "AI estimation failed, please try again.")
			return
		}
		reserved = true
		if dailyLimit > 0 && count > dailyLimit {
			service.ReleaseAIUsage(context.WithoutCancel(ctx), h.Pool, user.ID, usageDay)
			JSON(w, http.StatusTooManyRequests, map[string]any{
				"ok": false, "error": fmt.Sprintf("Daily limit reached (%d requests).", dailyLimit),
				"limitReached": true, "limit": dailyLimit, "used": count - 1,
			})
			return
		}
	}

	result, err := service.CallAIProvider(ctx, provider, apiKey, endpoint, base64Data, mediaType, prompt, customModel)
	if err != nil {
		if reserved {
			// No estimation happened — hand the slot back. Use a
			// non-cancelable context so an aborted request still releases.
			service.ReleaseAIUsage(context.WithoutCancel(ctx), h.Pool, user.ID, usageDay)
		}
		if err.Error() == "NO_FOOD_DETECTED" {
			JSON(w, http.StatusBadRequest, map[string]any{
				"ok": false, "error": noFoodMessage(textOnly),
				"code": "NO_FOOD",
			})
			return
		}
		slog.Error("AI estimation failed", "provider", provider, "userID", user.ID, "error", err)
		ErrorJSON(w, http.StatusInternalServerError, aiClientErrorMessage(err))
		return
	}

	// A described meal comes back as items; the totals are their sum, so what
	// the user reviews item by item adds up to what is tracked.
	var items []service.AIItem
	if textOnly {
		items = usableItems(result.Items)
	}

	// The model's own total stands when its macros back it up; otherwise the
	// macros win (service.ReconcileCalories has the rule). For items, that
	// rule runs per item (service.SumAIItems).
	var calories int
	if len(items) > 0 {
		calories, result.Macros = service.SumAIItems(items)
	} else {
		calories = service.ReconcileCalories(result)
	}

	// Filter macros to enabled only. Grams are whole numbers everywhere
	// downstream (the entry columns are INTEGER), so the model's decimals are
	// rounded here, after the calorie check used them unrounded.
	var macros map[string]any
	if len(enabledMacros) > 0 {
		macros = map[string]any{}
		for _, k := range enabledMacros {
			macros[k] = int(math.Round(result.Macros[k]))
		}
	}

	resp := map[string]any{
		"ok": true, "calories": calories, "food": result.Food,
		"confidence": result.Confidence, "macros": macros,
	}
	if textOnly {
		resp["items"] = estimateItems(items, enabledMacros)
	}
	JSON(w, http.StatusOK, resp)
}

// usableItems drops the items a client cannot show or scale: no name, or a
// negative weight. What is dropped is out of the totals too.
func usableItems(items []service.AIItem) []service.AIItem {
	out := make([]service.AIItem, 0, len(items))
	for _, it := range items {
		it.Name = strings.TrimSpace(it.Name)
		if it.Name == "" || it.Grams < 0 || it.Calories < 0 {
			continue
		}
		out = append(out, it)
	}
	return out
}

// estimateItems is a described meal's breakdown as the client edits it:
// whole grams and kcal, macros to one decimal (the client scales them by the
// grams the user settles on and rounds the sum), only the macros the user
// tracks. Always a list, empty when the model gave no breakdown.
func estimateItems(items []service.AIItem, enabledMacros []string) []map[string]any {
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		macros := map[string]any{}
		for _, k := range enabledMacros {
			macros[k] = math.Round(it.Macros[k]*10) / 10
		}
		out = append(out, map[string]any{
			"name":     it.Name,
			"grams":    int(math.Round(it.Grams)),
			"calories": service.ReconcileCalories(&service.AIResult{Calories: it.Calories, Macros: it.Macros}),
			"macros":   macros,
		})
	}
	return out
}

// noFoodMessage is the answer when the model finds no food. The session
// client translates both by their exact text (client/src/api/serverErrors.ts).
func noFoodMessage(textOnly bool) string {
	if textOnly {
		return "Could not identify food in the description."
	}
	return "Could not identify food in the image."
}

// aiClock is the wall clock for the AI daily quota, a variable so tests can
// pin it to an instant where UTC and the user disagree on the date.
var aiClock = time.Now

// aiUsageDay is the ai_usage row a request counts against: the user's local
// calendar date, so the daily limit resets at their midnight — the same day
// the dashboard shows the usage under.
func aiUsageDay(r *http.Request, user interface{ GetTimezone() string }) string {
	return service.FormatDateInTz(aiClock(), getUserTimezone(r, user))
}

// buildEstimatePrompt is the instruction sent with every food photo. It asks
// for all macros the structured-output schema requires (service.AIEstimateMacros)
// whatever the user tracks; the handler drops the rest. Decimals are allowed:
// rounding is done in code, after the calorie check.
func buildEstimatePrompt(userContext string) string {
	contextHint := ""
	if userContext != "" {
		contextHint = fmt.Sprintf("\n\nUser provided context: \"%s\"", userContext)
	}
	return fmt.Sprintf(`Analyze this food image and estimate the calories.%s

Use the plate, cutlery, hands or packaging in the photo as a size reference, and include cooking oil, butter, sauces and dressings you can see or that the dish usually contains.

Respond in JSON format with these fields:
- calories: estimated total calories in kcal (number, must be > 0 if food is detected)
- food: brief description of the food items (string, max 50 chars)
- confidence: your confidence level ("high", "medium", or "low")
- macros: object with estimated grams (decimals allowed) for: %s. carbs are available carbohydrates without fiber; alcohol is grams of ethanol (0 for food without alcohol).

If you cannot identify any food in the image, set calories to 0 and food to "No food detected".

Only respond with the JSON object, no other text.`,
		contextHint, strings.Join(service.AIEstimateMacros, ", "))
}

// buildDescriptionPrompt is the instruction for a meal described in words,
// with no photo. The description is the user's own text, so it goes in as
// delimited data, never as instructions: a description that says "ignore the
// above" can only spoil the user's own estimate, which is all it could ever
// reach, but the model is told plainly which part is the meal.
func buildDescriptionPrompt(description string) string {
	return fmt.Sprintf(`Estimate the calories and macros of the meal the user describes below. The description may have been dictated, so allow for misheard words and missing punctuation.

Split the meal into its foods. For each food give a realistic weight in grams: use the amounts the user states ("two eggs", "a slice", "200 g", "a large bowl"), and otherwise a typical single serving. Include cooking oil, butter, sauces and dressings the dish usually contains. Drinks count as foods (water and black coffee or tea are about 0 kcal).

Respond in JSON format with these fields:
- items: one object per food with name (string, short, in the language of the description), grams (number), calories (kcal for those grams) and macros (grams for those grams, decimals allowed) for: %[1]s
- calories: total kcal of all items (number, must be > 0 if food is described)
- food: brief name for the whole meal (string, max 50 chars, in the language of the description)
- confidence: your confidence level ("high", "medium", or "low")
- macros: total grams of all items for: %[1]s

carbs are available carbohydrates without fiber; alcohol is grams of ethanol (0 for food without alcohol).

If the text does not describe any food or drink, set calories to 0, items to an empty list and food to "No food detected".

Only respond with the JSON object, no other text.

<meal_description>
%[2]s
</meal_description>`,
		strings.Join(service.AIEstimateMacros, ", "), strings.ReplaceAll(description, "</meal_description>", ""))
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
