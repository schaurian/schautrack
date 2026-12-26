package to.schauer.schautrack.ui.addfood

import to.schauer.schautrack.data.model.EstimateItem
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.ui.today.parseDecimal
import kotlin.math.roundToInt

/** The server's cap for a description sent without a photo (`maxAIDescriptionChars`). */
const val MAX_DESCRIPTION_CHARS = 1000

/** Characters as the user and the server count them: a surrogate pair (an emoji) is one. */
fun descriptionLength(text: String): Int = text.count { !it.isLowSurrogate() }

/**
 * One estimated food in the review step (the web's `ReviewItem`): the AI's
 * numbers plus the grams field as typed ("120", "80,5", "").
 */
data class ReviewRow(val key: Int, val item: EstimateItem, val text: String) {
    /** The grams typed, or null while the field holds no usable number. */
    val grams: Double? get() = parseDecimal(text)

    val invalid: Boolean get() = grams.let { it == null || it < 0 }
}

/** Calories and macros of one item, unrounded. */
data class Scaled(val calories: Double, val macros: Map<Metric, Double>)

/**
 * The item's calories and macros for [grams], scaled from the AI's own amount
 * (`lib/aiItems.ts` scaleItem): 150 g of a 100 g / 155 kcal item is 232.5 kcal.
 * An item the AI gave no weight cannot be scaled and keeps its numbers.
 */
fun scaleItem(item: EstimateItem, grams: Double?): Scaled {
    val factor = if (item.grams > 0 && grams != null && grams >= 0) grams / item.grams else 1.0
    return Scaled(item.calories * factor, item.macros.mapValues { it.value * factor })
}

/** The entry the reviewed rows add up to: whole kcal and grams. */
data class ItemTotals(val calories: Int, val macros: Map<Metric, Int>)

/**
 * The web's `sumItems`: rounding happens once, on the sums, so ten items of
 * 0.4 g fat are 4 g, not 0. Only [enabledMacros] are summed.
 */
fun sumItems(rows: List<ReviewRow>, enabledMacros: List<Metric>): ItemTotals {
    var calories = 0.0
    val macros = enabledMacros.associateWith { 0.0 }.toMutableMap()
    for (row in rows) {
        val s = scaleItem(row.item, row.grams)
        calories += s.calories
        for (m in enabledMacros) macros[m] = macros.getValue(m) + (s.macros[m] ?: 0.0)
    }
    return ItemTotals(calories.roundToInt(), macros.mapValues { it.value.roundToInt() })
}
