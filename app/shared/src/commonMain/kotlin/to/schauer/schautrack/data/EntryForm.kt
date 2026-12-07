package to.schauer.schautrack.data

import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject

/**
 * What the entry editor holds: raw text per field, so a half-typed value is
 * never lost. Turned into v1 request bodies by [toCreateBody] / [toPatchBody].
 */
data class EntryForm(
    val name: String = "",
    val calories: String = "",
    val macros: Map<MacroKind, String> = emptyMap(),
) {
    fun macro(kind: MacroKind): String = macros[kind].orEmpty()

    fun withMacro(kind: MacroKind, value: String): EntryForm = copy(macros = macros + (kind to value))

    /** A validation message, or null when the form can be sent. */
    fun validate(autoCalc: Boolean): String? {
        val cal = calories.trim()
        if (cal.isNotEmpty() && cal.toIntOrNull() == null) return "Calories must be a whole number."
        for (kind in MacroKind.entries) {
            val v = macro(kind).trim()
            if (v.isEmpty()) continue
            val n = v.toIntOrNull() ?: return "${kind.label} must be a whole number of grams."
            if (n < 0 || n > 999) return "${kind.label} must be between 0 and 999 g."
        }
        val anyMacro = MacroKind.entries.any { macro(it).isNotBlank() }
        val hasCalories = cal.isNotEmpty() && !autoCalc
        if (!hasCalories && !anyMacro) {
            return if (autoCalc) "Enter at least one macro." else "Enter calories or at least one macro."
        }
        return null
    }

    /**
     * Body for `POST /entries`. Blank fields are omitted. With auto-calculated
     * calories the server replaces `calories` anyway, so it is not sent.
     */
    fun toCreateBody(date: String, autoCalc: Boolean): JsonObject = buildJsonObject {
        put("date", JsonPrimitive(date))
        name.trim().takeIf { it.isNotEmpty() }?.let { put("name", JsonPrimitive(it)) }
        if (!autoCalc) calories.trim().toIntOrNull()?.let { put("calories", JsonPrimitive(it)) }
        for (kind in MacroKind.entries) {
            macro(kind).trim().toIntOrNull()?.let { put(kind.key, JsonPrimitive(it)) }
        }
    }

    /**
     * Body for `PATCH /entries/{id}`: only what changed. A field emptied by the
     * user is sent as explicit `null` (the API clears it); an untouched field is
     * omitted (the API leaves it alone). `calories` is never sent while the
     * account auto-calculates them — the API answers 422 to that.
     */
    fun toPatchBody(original: Entry, autoCalc: Boolean): JsonObject = buildJsonObject {
        val newName = name.trim().ifEmpty { null }
        if (newName != original.name?.ifEmpty { null }) {
            put("name", newName?.let { JsonPrimitive(it) } ?: JsonNull)
        }
        if (!autoCalc) {
            val cal = calories.trim().toIntOrNull()
            if (cal != null && cal != original.calories) put("calories", JsonPrimitive(cal))
        }
        for (kind in MacroKind.entries) {
            val v = macro(kind).trim().toIntOrNull()
            if (v != original.macros[kind]) put(kind.key, v?.let { JsonPrimitive(it) } ?: JsonNull)
        }
    }

    companion object {
        fun from(entry: Entry) = EntryForm(
            name = entry.name.orEmpty(),
            calories = entry.calories.toString(),
            macros = MacroKind.entries.mapNotNull { k -> entry.macros[k]?.let { k to it.toString() } }.toMap(),
        )

        fun from(estimate: Estimate) = EntryForm(
            name = estimate.food.orEmpty(),
            calories = estimate.calories?.toString().orEmpty(),
            macros = estimate.macros.mapValues { it.value.toString() },
        )
    }
}

/** Totals for a day's entries. A macro is null when no entry recorded it. */
data class DayTotals(val calories: Int, val macros: Map<MacroKind, Int>) {
    companion object {
        fun of(entries: List<Entry>): DayTotals {
            val macros = buildMap {
                for (kind in MacroKind.entries) {
                    val values = entries.mapNotNull { it.macros[kind] }
                    if (values.isNotEmpty()) put(kind, values.sum())
                }
            }
            return DayTotals(entries.sumOf { it.calories }, macros)
        }
    }
}
