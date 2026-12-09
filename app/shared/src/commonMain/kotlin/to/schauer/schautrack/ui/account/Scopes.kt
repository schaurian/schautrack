package to.schauer.schautrack.ui.account

import androidx.compose.runtime.Composable
import org.jetbrains.compose.resources.pluralStringResource
import org.jetbrains.compose.resources.stringResource
import to.schauer.schautrack.resources.*

/** The API's resource areas, in the order the token UI lists them (service/apitoken.go). */
private val AREAS = listOf("entries", "weight", "todos", "foods", "notes", "plan", "links", "settings")
private const val AI = "ai:estimate"

/** One piece of a token's plain-language scope line. */
sealed interface ScopePart {
    data object Full : ScopePart
    data object FullExceptAi : ScopePart
    data class Area(val area: String, val viewOnly: Boolean) : ScopePart
    data object Ai : ScopePart
    data class Raw(val scope: String) : ScopePart
}

/**
 * A token's scopes as the web's scopeSummary: everything writable (+ AI) is
 * "Full access", else the areas it reaches, read-only ones as view only. A
 * `:write` scope implies its `:read`. Unknown scopes are kept as they are.
 */
fun scopeParts(scopes: List<String>): List<ScopePart> {
    val has = scopes.toSet()
    if (AREAS.all { "$it:write" in has }) return listOf(if (AI in has) ScopePart.Full else ScopePart.FullExceptAi)
    val known = AREAS.flatMap { listOf("$it:read", "$it:write") }.toSet() + AI
    return AREAS.mapNotNull { a ->
        when {
            "$a:write" in has -> ScopePart.Area(a, viewOnly = false)
            "$a:read" in has -> ScopePart.Area(a, viewOnly = true)
            else -> null
        }
    } + listOfNotNull(ScopePart.Ai.takeIf { AI in has }) + scopes.filter { it !in known }.map { ScopePart.Raw(it) }
}

/** The Passkeys row's value: "None" rather than "0 passkeys" (English plurals have no zero form), else the count. */
@Composable
fun passkeyRowValue(count: Int): String =
    if (count == 0) stringResource(Res.string.settings__accountsections_passkeynone)
    else pluralStringResource(Res.plurals.settings__accountsections_passkeycount, count, count.toString())

@Composable
private fun areaLabel(area: String): String = when (area) {
    "entries" -> stringResource(Res.string.settings__apitokens_scopesummary_areas_entries)
    "weight" -> stringResource(Res.string.settings__apitokens_scopesummary_areas_weight)
    "todos" -> stringResource(Res.string.settings__apitokens_scopesummary_areas_todos)
    "foods" -> stringResource(Res.string.settings__apitokens_scopesummary_areas_foods)
    "notes" -> stringResource(Res.string.settings__apitokens_scopesummary_areas_notes)
    "plan" -> stringResource(Res.string.settings__apitokens_scopesummary_areas_plan)
    "links" -> stringResource(Res.string.settings__apitokens_scopesummary_areas_links)
    "settings" -> stringResource(Res.string.settings__apitokens_scopesummary_areas_settings)
    else -> area
}

/** [scopeParts] in words: "Full access", or "Food entries, Weight (view only), AI photo estimates". */
@Composable
fun scopeSummary(scopes: List<String>): String = scopeParts(scopes).map { p ->
    when (p) {
        ScopePart.Full -> stringResource(Res.string.settings__apitokens_scopesummary_full)
        ScopePart.FullExceptAi -> stringResource(Res.string.settings__apitokens_scopesummary_allexceptai)
        is ScopePart.Area -> if (p.viewOnly) stringResource(Res.string.settings__apitokens_scopesummary_viewonly, areaLabel(p.area)) else areaLabel(p.area)
        ScopePart.Ai -> stringResource(Res.string.settings__apitokens_scopesummary_areas_ai)
        is ScopePart.Raw -> p.scope
    }
}.joinToString(", ")
