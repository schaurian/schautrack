package to.schauer.schautrack.data

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Shared JSON config: the API may add fields, so unknown keys are ignored when reading. */
val ApiJson = Json {
    ignoreUnknownKeys = true
    coerceInputValues = true
    explicitNulls = false
}

@Serializable
data class Macros(
    @SerialName("protein_g") val protein: Int? = null,
    @SerialName("carbs_g") val carbs: Int? = null,
    @SerialName("fat_g") val fat: Int? = null,
    @SerialName("fiber_g") val fiber: Int? = null,
    @SerialName("sugar_g") val sugar: Int? = null,
) {
    operator fun get(kind: MacroKind): Int? = when (kind) {
        MacroKind.Protein -> protein
        MacroKind.Carbs -> carbs
        MacroKind.Fat -> fat
        MacroKind.Fiber -> fiber
        MacroKind.Sugar -> sugar
    }
}

/** The five macros, in the order the app shows them. [key] is the v1 field name. */
enum class MacroKind(val key: String, val label: String, val estimateKey: String) {
    Protein("protein_g", "Protein", "protein"),
    Carbs("carbs_g", "Carbs", "carbs"),
    Fat("fat_g", "Fat", "fat"),
    Fiber("fiber_g", "Fiber", "fiber"),
    Sugar("sugar_g", "Sugar", "sugar"),
}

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

@Serializable
data class Weight(
    val date: String,
    val weight: Double,
    val unit: String = "kg",
    @SerialName("body_fat") val bodyFat: Double? = null,
)

@Serializable
data class WeightList(
    val data: List<Weight> = emptyList(),
    @SerialName("has_more") val hasMore: Boolean = false,
    @SerialName("next_cursor") val nextCursor: String? = null,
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
)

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

@Serializable
data class Shares(
    val nutrition: Boolean = false,
    val weight: Boolean = false,
    val notes: Boolean = false,
    val todos: Boolean = false,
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
) {
    /**
     * The label you gave the link, else the email's local part (as the web's
     * dashboard and the saved-food owner chip): a full address clipped
     * mid-character in the person picker. Settings → Sharing still shows it.
     */
    val displayName: String get() = label?.takeIf { it.isNotBlank() } ?: email.substringBefore('@').ifEmpty { email }
}

@Serializable
data class LinkList(val data: List<Link> = emptyList())

/** An AI nutrition estimate. Every field is optional: the shape is free-form in the spec. */
data class Estimate(
    val food: String?,
    val calories: Int?,
    val confidence: String?,
    val macros: Map<MacroKind, Int>,
)
