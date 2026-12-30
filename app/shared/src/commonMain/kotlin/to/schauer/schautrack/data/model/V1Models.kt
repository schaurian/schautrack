package to.schauer.schautrack.data.model

import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

// The /api/v1 contract (docs/api-v1.md, api/openapi.json at parity-b1), one
// class per schema, snake_case via @SerialName. Response classes give every
// field a default so an older server that lacks a field still decodes; the
// version gate (MIN_SERVER_VERSION) keeps such servers out of the real UI.
// Request classes use Optional for every field that may be left out.

/** One value per metric: calories (kcal) and the five macros (grams). */
@Serializable
data class MacroSet<T>(
    val calories: T,
    val protein: T,
    val carbs: T,
    val fat: T,
    val fiber: T,
    val sugar: T,
) {
    operator fun get(metric: Metric): T = when (metric) {
        Metric.Calories -> calories
        Metric.Protein -> protein
        Metric.Carbs -> carbs
        Metric.Fat -> fat
        Metric.Fiber -> fiber
        Metric.Sugar -> sugar
    }

    companion object {
        fun <T> of(v: T) = MacroSet(v, v, v, v, v, v)
    }
}

/** The six metrics in the web's order. [key] is the JSON key in goals/modes/toggles and in DotReason. */
enum class Metric(val key: String) {
    Calories("calories"), Protein("protein"), Carbs("carbs"), Fat("fat"), Fiber("fiber"), Sugar("sugar");

    companion object {
        val macros = listOf(Protein, Carbs, Fat, Fiber, Sugar)
        fun fromKey(key: String): Metric? = entries.firstOrNull { it.key == key }
    }
}

/** A PATCH for a [MacroSet]: an absent leaf is left alone. */
@Serializable
data class MacroPatch<T>(
    val calories: Optional<T> = Optional.Absent,
    val protein: Optional<T> = Optional.Absent,
    val carbs: Optional<T> = Optional.Absent,
    val fat: Optional<T> = Optional.Absent,
    val fiber: Optional<T> = Optional.Absent,
    val sugar: Optional<T> = Optional.Absent,
)

@Serializable
data class Macros(
    @SerialName("protein_g") val protein: Int? = null,
    @SerialName("carbs_g") val carbs: Int? = null,
    @SerialName("fat_g") val fat: Int? = null,
    @SerialName("fiber_g") val fiber: Int? = null,
    @SerialName("sugar_g") val sugar: Int? = null,
)

// ---- /me ----

@Serializable
data class AiUsage(
    @SerialName("used_today") val usedToday: Int = 0,
    /** null = unlimited. */
    @SerialName("daily_limit") val dailyLimit: Int? = null,
    /** null = unlimited. */
    val remaining: Int? = null,
    /** The company a food photo goes to ("OpenAI", …), named next to the photo picker; null = none configured. */
    val provider: String? = null,
    /** The account agreed to send photos to [provider]; asked before the first estimate while false. */
    @SerialName("photo_consent") val photoConsent: Boolean = false,
)

@Serializable
data class Me(
    val user: MeUser,
    val token: MeToken,
    val server: MeServer,
    val features: MeFeatures = MeFeatures(),
)

@Serializable
data class MeUser(
    val id: Long,
    val email: String,
    @SerialName("daily_goal") val dailyGoal: Int? = null,
    val timezone: String = "UTC",
    @SerialName("weight_unit") val weightUnit: String = "kg",
    val language: String? = null,
    /** The first day of the week the account picked ("monday", "sunday", "saturday"); null is Automatic (locale). */
    @SerialName("week_start") val weekStart: String? = null,
    val goals: MacroSet<Int?> = MacroSet.of(null),
    @SerialName("goal_modes") val goalModes: MacroSet<String> = DEFAULT_MODES,
    val enabled: MacroSet<Boolean> = DEFAULT_ENABLED,
    @SerialName("goal_threshold") val goalThreshold: Int = 0,
    @SerialName("onboarding_completed") val onboardingCompleted: Boolean = true,
    val ai: AiUsage = AiUsage(),
    /**
     * The Today page's sections in the account's order, each once; todos/notes visibility is
     * `features.todos`/`features.notes`. Null from a server older than the setting: Today then
     * uses DEFAULT_TODAY_SECTIONS and Settings hides the Today page card (the PATCH would be refused).
     */
    @SerialName("today_sections") val todaySections: List<TodaySectionSetting>? = null,
) {
    companion object {
        /** service.MacroGoalModes: protein and fiber are targets, the rest limits. */
        val DEFAULT_MODES = MacroSet("limit", "target", "limit", "limit", "target", "limit")
        val DEFAULT_ENABLED = MacroSet(calories = true, protein = false, carbs = false, fat = false, fiber = false, sugar = false)
    }
}

@Serializable
data class MeToken(
    val id: Long,
    val name: String = "",
    val prefix: String = "",
    val scopes: List<String> = emptyList(),
    @SerialName("expires_at") val expiresAt: String? = null,
)

@Serializable
data class MeServer(
    val today: String,
    val version: String = "",
    val features: ServerFeatures = ServerFeatures(),
)

@Serializable
data class ServerFeatures(
    @SerialName("ai_estimate") val aiEstimate: Boolean = false,
    val barcode: Boolean = false,
)

@Serializable
data class MeFeatures(
    @SerialName("auto_calc_calories") val autoCalcCalories: Boolean = false,
    @SerialName("body_fat") val bodyFat: Boolean = false,
    val macros: Boolean = false,
    val notes: Boolean = false,
    val todos: Boolean = false,
)

/** One row of `user.today_sections`. [id] stays a string: a section a newer server adds is dropped, not a decode error. */
@Serializable
data class TodaySectionSetting(
    val id: String,
    val visible: Boolean,
)

@Serializable
data class FeaturesPatch(
    val todos: Optional<Boolean> = Optional.Absent,
    val notes: Optional<Boolean> = Optional.Absent,
    @SerialName("body_fat") val bodyFat: Optional<Boolean> = Optional.Absent,
)

/** PATCH /me. Every key is merged into what is stored; an absent key is left alone. */
@Serializable
data class MePatch(
    @SerialName("daily_goal") val dailyGoal: Optional<Int> = Optional.Absent,
    val goals: Optional<MacroPatch<Int>> = Optional.Absent,
    @SerialName("goal_modes") val goalModes: Optional<MacroPatch<String>> = Optional.Absent,
    val enabled: Optional<MacroPatch<Boolean>> = Optional.Absent,
    @SerialName("goal_threshold") val goalThreshold: Optional<Int> = Optional.Absent,
    @SerialName("auto_calc_calories") val autoCalcCalories: Optional<Boolean> = Optional.Absent,
    val features: Optional<FeaturesPatch> = Optional.Absent,
    @SerialName("onboarding_completed") val onboardingCompleted: Optional<Boolean> = Optional.Absent,
    /** true records consent to send food photos to the configured AI provider; false withdraws it. */
    @SerialName("ai_photo_consent") val aiPhotoConsent: Optional<Boolean> = Optional.Absent,
    val timezone: Optional<String> = Optional.Absent,
    @SerialName("weight_unit") val weightUnit: Optional<String> = Optional.Absent,
    /** null restores automatic. */
    val language: Optional<String> = Optional.Absent,
    /** "monday" | "sunday" | "saturday"; null restores automatic. */
    @SerialName("week_start") val weekStart: Optional<String> = Optional.Absent,
    /** The Today page's order and visibility; null restores the default order (todos/notes switches untouched). */
    @SerialName("today_sections") val todaySections: Optional<List<TodaySectionSetting>> = Optional.Absent,
) {
    /** Convenience: `MePatch(goals = MacroPatch(...))` reads better through these. */
    constructor(goals: MacroPatch<Int>) : this(goals = Optional.Value(goals))
}

// ---- /days ----

@Serializable
data class DayMacros(
    val protein: Int = 0,
    val carbs: Int = 0,
    val fat: Int = 0,
    val fiber: Int = 0,
    val sugar: Int = 0,
)

@Serializable
data class DotReason(
    val metric: String,
    val total: Int,
    val goal: Int,
    val mode: String,
)

/** `none|zero|under|over|over_threshold`, as the web's day dots read them. */
enum class DayStatus(val wire: String) {
    None("none"), Zero("zero"), Under("under"), Over("over"), OverThreshold("over_threshold");

    companion object {
        fun of(wire: String): DayStatus = entries.firstOrNull { it.wire == wire } ?: None
    }
}

@Serializable
data class DayStat(
    val date: String,
    val calories: Int = 0,
    val macros: DayMacros = DayMacros(),
    @SerialName("entry_count") val entryCount: Int = 0,
    val status: String = "none",
    val reason: DotReason? = null,
    /** Every goal the account sets, calories first; empty from a server older than the field. */
    val goals: List<DayGoal> = emptyList(),
) {
    val dayStatus: DayStatus get() = DayStatus.of(status)
}

/** One goal on one day: the metric's total, its goal, `limit`/`target`, and its own `zero|pending|under|over|over_threshold`. */
@Serializable
data class DayGoal(
    val metric: String,
    val total: Int = 0,
    val goal: Int = 0,
    val mode: String = "limit",
    val status: String = "zero",
)

@Serializable
data class Days(
    val data: List<DayStat> = emptyList(),
    /** The TARGET account's calorie goal. */
    val goal: Int? = null,
    val threshold: Int = 0,
)

// ---- entries ----

@Serializable
data class Entry(
    val id: Long,
    val date: String,
    val calories: Int,
    val name: String? = null,
    @SerialName("local_time") val localTime: String = "",
    @SerialName("created_at") val createdAt: String = "",
    val macros: Macros = Macros(),
)

@Serializable
data class EntryList(
    val data: List<Entry> = emptyList(),
    @SerialName("has_more") val hasMore: Boolean = false,
    @SerialName("next_cursor") val nextCursor: String? = null,
)

/**
 * POST /entries. Supply calories, at least one macro, or both. Under auto-calc leave [calories] absent,
 * except for a [restore], which keeps the calories it sends.
 */
@Serializable
data class EntryCreate(
    val calories: Optional<Int> = Optional.Absent,
    val name: Optional<String> = Optional.Absent,
    val date: Optional<String> = Optional.Absent,
    @SerialName("protein_g") val protein: Optional<Int> = Optional.Absent,
    @SerialName("carbs_g") val carbs: Optional<Int> = Optional.Absent,
    @SerialName("fat_g") val fat: Optional<Int> = Optional.Absent,
    @SerialName("fiber_g") val fiber: Optional<Int> = Optional.Absent,
    @SerialName("sugar_g") val sugar: Optional<Int> = Optional.Absent,
    /** true: Undo putting a deleted entry back; the server stores [calories] as sent, never recomputed. */
    val restore: Optional<Boolean> = Optional.Absent,
)

/**
 * PATCH /entries/{id}. null clears a macro or the name. Under auto-calc, calories is rejected when the
 * entry has protein, carbs or fat after the update, and accepted otherwise.
 */
@Serializable
data class EntryPatch(
    val calories: Optional<Int> = Optional.Absent,
    val name: Optional<String> = Optional.Absent,
    val date: Optional<String> = Optional.Absent,
    @SerialName("protein_g") val protein: Optional<Int> = Optional.Absent,
    @SerialName("carbs_g") val carbs: Optional<Int> = Optional.Absent,
    @SerialName("fat_g") val fat: Optional<Int> = Optional.Absent,
    @SerialName("fiber_g") val fiber: Optional<Int> = Optional.Absent,
    @SerialName("sugar_g") val sugar: Optional<Int> = Optional.Absent,
)

// ---- weight ----

@Serializable
data class Weight(
    val date: String,
    val weight: Double,
    val unit: String = "kg",
    @SerialName("body_fat") val bodyFat: Double? = null,
    @SerialName("created_at") val createdAt: String = "",
    @SerialName("updated_at") val updatedAt: String = "",
)

@Serializable
data class WeightList(
    val data: List<Weight> = emptyList(),
    @SerialName("has_more") val hasMore: Boolean = false,
    @SerialName("next_cursor") val nextCursor: String? = null,
)

/** PUT /weight/{date}. Absent body fat leaves a stored reading alone; Value(null) clears it. */
@Serializable
data class WeightInput(
    val weight: Double,
    @SerialName("body_fat") val bodyFat: Optional<Double> = Optional.Absent,
)

// ---- saved foods ----

@Serializable
data class SavedFood(
    val id: Long,
    val name: String,
    val calories: Int? = null,
    val emoji: String? = null,
    val macros: Macros = Macros(),
    @SerialName("use_count") val useCount: Int = 0,
    @SerialName("last_used_at") val lastUsedAt: String? = null,
    @SerialName("created_at") val createdAt: String = "",
    @SerialName("updated_at") val updatedAt: String = "",
)

@Serializable
data class SavedFoodList(val data: List<SavedFood> = emptyList())

@Serializable
data class SavedFoodInput(
    val name: String,
    val calories: Optional<Int> = Optional.Absent,
    val emoji: Optional<String> = Optional.Absent,
    @SerialName("protein_g") val protein: Optional<Int> = Optional.Absent,
    @SerialName("carbs_g") val carbs: Optional<Int> = Optional.Absent,
    @SerialName("fat_g") val fat: Optional<Int> = Optional.Absent,
    @SerialName("fiber_g") val fiber: Optional<Int> = Optional.Absent,
    @SerialName("sugar_g") val sugar: Optional<Int> = Optional.Absent,
)

@Serializable
data class SavedFoodPatch(
    val name: Optional<String> = Optional.Absent,
    val calories: Optional<Int> = Optional.Absent,
    /** null clears the emoji. */
    val emoji: Optional<String> = Optional.Absent,
    @SerialName("protein_g") val protein: Optional<Int> = Optional.Absent,
    @SerialName("carbs_g") val carbs: Optional<Int> = Optional.Absent,
    @SerialName("fat_g") val fat: Optional<Int> = Optional.Absent,
    @SerialName("fiber_g") val fiber: Optional<Int> = Optional.Absent,
    @SerialName("sugar_g") val sugar: Optional<Int> = Optional.Absent,
)

@Serializable
data class TrackInput(
    val date: Optional<String> = Optional.Absent,
    val quantity: Optional<Int> = Optional.Absent,
)

/**
 * GET /barcode/{code}: the OpenFoodFacts product, per 100 g. Free-form in the
 * spec; these are the keys `handler/barcode.go` writes. [note] is set when the
 * product has no calorie data.
 */
data class BarcodeFood(
    val name: String?,
    val caloriesPer100g: Double?,
    val macrosPer100g: Map<Metric, Double>,
    val servingSize: String?,
    val servingQuantity: Double?,
    val note: String?,
)

/**
 * An AI nutrition estimate. Free-form in the spec, so every field is optional.
 * [items] come only with an estimate from a description (no photo): the meal
 * split into foods, which the totals add up to; empty without a breakdown.
 */
data class Estimate(
    val food: String?,
    val calories: Int?,
    val confidence: String?,
    val macros: Map<Metric, Int>,
    val items: List<EstimateItem> = emptyList(),
)

/**
 * One food of a described meal: the model's [grams] and the [calories] and
 * [macros] (grams, to one decimal) for that weight. Kept unrounded so the
 * review step rounds once, on the sums.
 */
data class EstimateItem(
    val name: String,
    val grams: Double,
    val calories: Double,
    val macros: Map<Metric, Double>,
)

// ---- todos ----

/**
 * When a todo recurs, as `service.ValidateSchedule` accepts it: `daily`, or
 * `weekdays` with ISO days 1 = Monday … 7 = Sunday. (B1's spec text says
 * `weekly` with 0 = Sunday; the server rejects that, so the server wins.)
 */
@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class Schedule(
    val type: String,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val days: List<Int>? = null,
) {
    companion object {
        val Daily = Schedule("daily")

        /** [isoDays]: 1 = Monday … 7 = Sunday. */
        fun weekdays(isoDays: Collection<Int>) = Schedule("weekdays", isoDays.distinct().sorted())
    }
}

@Serializable
data class Todo(
    val id: Long,
    val name: String,
    val schedule: Schedule = Schedule.Daily,
    @SerialName("time_of_day") val timeOfDay: String? = null,
    @SerialName("sort_order") val sortOrder: Int = 0,
    @SerialName("created_at") val createdAt: String = "",
)

@Serializable
data class TodoList(val data: List<Todo> = emptyList())

@Serializable
data class TodoInput(
    val name: String,
    val schedule: Schedule,
    @SerialName("time_of_day") val timeOfDay: Optional<String> = Optional.Absent,
)

/** PATCH /todos/{id}. v1 has no sort field: reordering is not part of the v1 contract. */
@Serializable
data class TodoPatch(
    val name: Optional<String> = Optional.Absent,
    val schedule: Optional<Schedule> = Optional.Absent,
    /** null clears the time. */
    @SerialName("time_of_day") val timeOfDay: Optional<String> = Optional.Absent,
)

@Serializable
data class TodoDayItem(
    val id: Long,
    val name: String,
    val completed: Boolean = false,
    val streak: Int = 0,
    @SerialName("missed_since") val missedSince: String? = null,
    @SerialName("time_of_day") val timeOfDay: String? = null,
)

@Serializable
data class TodoDayList(val data: List<TodoDayItem> = emptyList())

@Serializable
data class Completion(
    @SerialName("todo_id") val todoId: Long,
    val date: String,
    val completed: Boolean,
)

// ---- notes ----

@Serializable
data class Note(
    val date: String,
    val content: String = "",
    @SerialName("updated_at") val updatedAt: String? = null,
)

// ---- plan (camelCase on the wire, except the snake_case WeightGoal) ----

@Serializable
data class PlanMetricsView(
    val heightCm: Double? = null,
    val birthYear: Int? = null,
    val sex: String? = null,
    val activityLevel: String? = null,
    val complete: Boolean = false,
)

@Serializable
data class WeightGoal(
    val id: Long,
    @SerialName("user_id") val userId: Long = 0,
    @SerialName("start_weight") val startWeight: Double,
    @SerialName("target_weight") val targetWeight: Double,
    @SerialName("start_date") val startDate: String = "",
    @SerialName("pace_mode") val paceMode: String,
    @SerialName("rate_per_week") val ratePerWeek: Double? = null,
    @SerialName("target_date") val targetDate: String? = null,
    @SerialName("activity_level") val activityLevel: String? = null,
    val status: String = "active",
    @SerialName("achieved_at") val achievedAt: String? = null,
    @SerialName("created_at") val createdAt: String = "",
    @SerialName("updated_at") val updatedAt: String = "",
)

@Serializable
data class CurvePoint(val week: Int, val weight: Double)

@Serializable
data class PlanComputed(
    val bmr: Double = 0.0,
    val bmrFormula: String = "",
    val tdee: Double = 0.0,
    val budgetKcal: Int = 0,
    val budgetClamped: Boolean = false,
    val ratePerWeek: Double = 0.0,
    val etaWeeks: Double = 0.0,
    val etaDate: String? = null,
    val planCurve: List<CurvePoint> = emptyList(),
)

@Serializable
data class PlanTrend(
    val hasData: Boolean = false,
    val slopePerWeek: Double = 0.0,
    val projectedWeeks: Double = -1.0,
    val projectedDate: String? = null,
    val status: String = "insufficient_data",
)

@Serializable
data class HealthyRange(val min: Double, val max: Double)

@Serializable
data class BodyComposition(
    val date: String,
    val bodyFatPct: Double,
    val fatMass: Double,
    val leanMass: Double,
    val category: String? = null,
    val ageDays: Int = 0,
    val stale: Boolean = false,
)

@Serializable
data class SeriesPoint(val date: String, val weight: Double, val bodyFat: Double? = null)

@Serializable
data class PlanWarning(val code: String, val message: String = "")

@Serializable
data class Plan(
    val unit: String = "kg",
    val metrics: PlanMetricsView = PlanMetricsView(),
    val goal: WeightGoal? = null,
    val currentWeight: Double? = null,
    val currentCalorieGoal: Int? = null,
    val bmi: Double? = null,
    val bmiCategory: String? = null,
    val healthyRange: HealthyRange? = null,
    val composition: BodyComposition? = null,
    val computed: PlanComputed? = null,
    val trend: PlanTrend? = null,
    val series: List<SeriesPoint> = emptyList(),
    val warnings: List<PlanWarning> = emptyList(),
    val disclaimer: String = "",
)

/** PUT /plan/metrics replaces all four: a null field is cleared. */
@Serializable
data class PlanMetrics(
    @SerialName("height_cm") val heightCm: Double? = null,
    @SerialName("birth_year") val birthYear: Int? = null,
    val sex: String? = null,
    @SerialName("activity_level") val activityLevel: String? = null,
)

/** PUT /plan/goal. Weights in the account's own unit, sent as entered (never converted). */
@Serializable
data class PlanGoalInput(
    @SerialName("target_weight") val targetWeight: Double,
    /** `rate` or `date`. */
    @SerialName("pace_mode") val paceMode: String,
    @SerialName("rate_per_week") val ratePerWeek: Optional<Double> = Optional.Absent,
    @SerialName("target_date") val targetDate: Optional<String> = Optional.Absent,
)

@Serializable
data class AppliedBudget(val budget: Int)

// ---- links ----

@Serializable
data class Shares(
    val nutrition: Boolean = false,
    val weight: Boolean = false,
    val todos: Boolean = false,
    val notes: Boolean = false,
    val savedfoods: Boolean = false,
)

@Serializable
data class Link(
    @SerialName("user_id") val userId: Long,
    val email: String,
    val label: String? = null,
    val timezone: String = "UTC",
    @SerialName("shares_with_me") val sharesWithMe: Shares = Shares(),
    @SerialName("shares_to_them") val sharesToThem: Shares = Shares(),
    /**
     * The macros this account tracks (`protein` … `sugar` → true). Only those
     * are shared with you; anything else is "Not shared", as on the web. A
     * server that does not send it shares none.
     */
    @SerialName("macros_enabled") val macrosEnabled: Map<String, Boolean> = emptyMap(),
) {
    /**
     * The label you gave the link, else the email's local part (as the web's
     * dashboard and the saved-food owner chip): a full address clipped
     * mid-character in the person picker. Settings → Sharing still shows it.
     */
    val displayName: String get() = label?.takeIf { it.isNotBlank() } ?: email.substringBefore('@').ifEmpty { email }
}

@Serializable
data class LinkRequest(
    val id: Long,
    val email: String,
    @SerialName("created_at") val createdAt: String = "",
)

@Serializable
data class PendingLinks(
    val incoming: List<LinkRequest> = emptyList(),
    val outgoing: List<LinkRequest> = emptyList(),
)

/** GET /links: accepted links, pending requests both ways, and the slots. */
@Serializable
data class Links(
    val data: List<Link> = emptyList(),
    val pending: PendingLinks = PendingLinks(),
    @SerialName("max_links") val maxLinks: Int = 0,
    @SerialName("available_slots") val availableSlots: Int = 0,
)

/** What I share with them; an absent category is left alone. */
@Serializable
data class SharesPatch(
    val nutrition: Optional<Boolean> = Optional.Absent,
    val weight: Optional<Boolean> = Optional.Absent,
    val todos: Optional<Boolean> = Optional.Absent,
    val notes: Optional<Boolean> = Optional.Absent,
    val savedfoods: Optional<Boolean> = Optional.Absent,
)

@Serializable
data class LinkPatch(
    /** null clears the label. */
    val label: Optional<String> = Optional.Absent,
    @SerialName("shares_to_them") val sharesToThem: Optional<SharesPatch> = Optional.Absent,
)

// ---- events ----

/** A change notification from GET /events. A hint to refetch, never data. */
data class ServerEvent(val name: String, val sourceUserId: Long?) {
    /** True for [Resync]: every screen refetches what it shows, whoever it belongs to. */
    val isResync: Boolean get() = name == RESYNC

    companion object {
        /**
         * App-local, never sent by the server: the shell emits it when the app
         * comes back to the foreground or the stream reconnects. Events are
         * dropped while no stream is open, so on that edge nothing on screen can
         * be trusted to be current.
         */
        const val RESYNC = "app-resync"
        val Resync = ServerEvent(RESYNC, null)
    }
}
