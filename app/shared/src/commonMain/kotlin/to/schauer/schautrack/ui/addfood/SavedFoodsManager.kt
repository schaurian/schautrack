package to.schauer.schautrack.ui.addfood

import androidx.lifecycle.ViewModel
import to.schauer.schautrack.platform.codePointList
import to.schauer.schautrack.platform.isLetterOrDigitCodePoint
import to.schauer.schautrack.platform.isWhitespaceCodePoint
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.SavedFood
import to.schauer.schautrack.data.model.SavedFoodInput
import to.schauer.schautrack.data.model.SavedFoodPatch

/** A saved food being added ([id] null) or edited; amounts as typed. */
data class FoodDraft(
    val id: Long? = null,
    val name: String = "",
    val emoji: String = "",
    val calories: String = "",
    val macros: Map<Metric, String> = emptyMap(),
) {
    companion object {
        fun of(f: SavedFood) = FoodDraft(
            id = f.id, name = f.name, emoji = f.emoji.orEmpty(), calories = f.calories?.toString().orEmpty(),
            macros = Metric.macros.mapNotNull { m -> macroOf(f, m)?.let { m to it.toString() } }.toMap(),
        )
    }
}

fun macroOf(f: SavedFood, m: Metric): Int? = when (m) {
    Metric.Protein -> f.macros.protein
    Metric.Carbs -> f.macros.carbs
    Metric.Fat -> f.macros.fat
    Metric.Fiber -> f.macros.fiber
    Metric.Sugar -> f.macros.sugar
    Metric.Calories -> f.calories
}

enum class DraftError { NameRequired, Emoji, Value }

data class SavedFoodsState(
    val loading: Boolean = true,
    val failed: Boolean = false,
    val foods: List<SavedFood> = emptyList(),
    val search: String = "",
    val draft: FoodDraft? = null,
    val draftError: DraftError? = null,
    /** Field errors of the draft by "calories" or a macro key. */
    val fieldErrors: Map<String, FieldCheck> = emptyMap(),
    val saving: Boolean = false,
    val busy: Long? = null,
)

sealed interface SavedFoodsMessage {
    data class Deleted(val food: SavedFood) : SavedFoodsMessage
    data class Failed(val kind: SavedFoodsFail, val detail: String?) : SavedFoodsMessage
    data object SessionExpired : SavedFoodsMessage
}

enum class SavedFoodsFail { Save, Update, Delete, Restore }

/**
 * Settings → Saved foods: my saved foods with name, emoji, calories and the
 * enabled macros (the web's SavedFoodsModal). A PATCH carries only what
 * changed; a cleared value is sent as null.
 */
class SavedFoodsViewModel(
    private val apis: Apis,
    private val newKey: () -> String = { kotlin.uuid.Uuid.random().toString() },
) : ViewModel() {
    private val _state = MutableStateFlow(SavedFoodsState())
    val state: StateFlow<SavedFoodsState> = _state.asStateFlow()

    private val _messages = Channel<SavedFoodsMessage>(Channel.BUFFERED)
    val messages: Flow<SavedFoodsMessage> = _messages.receiveAsFlow()

    init {
        load()
    }

    private var shown = false

    /** The manager was shown again (it outlives the sheet): re-read, so foods saved elsewhere since are listed. */
    fun onShown() {
        if (shown) load() else shown = true
    }

    fun load() {
        viewModelScope.launch {
            try {
                val foods = apis.foods.saved(null)
                _state.update { it.copy(loading = false, failed = false, foods = foods) }
            } catch (e: Exception) {
                if (e is ApiException && e.isUnauthorized) _messages.send(SavedFoodsMessage.SessionExpired)
                _state.update { it.copy(loading = false, failed = true) }
            }
        }
    }

    fun setSearch(q: String) = _state.update { it.copy(search = q) }

    fun startNew() = _state.update { it.copy(draft = FoodDraft(), draftError = null, fieldErrors = emptyMap()) }

    fun edit(food: SavedFood) = _state.update { it.copy(draft = FoodDraft.of(food), draftError = null, fieldErrors = emptyMap()) }

    fun cancel() = _state.update { it.copy(draft = null, draftError = null, fieldErrors = emptyMap()) }

    fun onDraft(d: FoodDraft) = _state.update { it.copy(draft = d, draftError = null, fieldErrors = emptyMap()) }

    /** Validates the draft; returns the evaluated (calories, macros) or null after flagging the problem. */
    private fun values(d: FoodDraft, macros: List<Metric>): Pair<Int?, Map<Metric, Int?>>? {
        if (d.name.isBlank()) {
            _state.update { it.copy(draftError = DraftError.NameRequired) }
            return null
        }
        if (d.emoji.isNotBlank() && !isSingleEmoji(d.emoji.trim())) {
            _state.update { it.copy(draftError = DraftError.Emoji) }
            return null
        }
        val errors = mutableMapOf<String, FieldCheck>()
        val cal = checkAmount(AmountField.Calories, d.calories, 1, AmountExpression.localeUsesDecimalComma()).also {
            if (it !is FieldCheck.Ok) errors["calories"] = it
        }
        val mac = macros.associateWith { m ->
            checkAmount(AmountField.Macro, d.macros[m].orEmpty(), 1, AmountExpression.localeUsesDecimalComma()).also {
                if (it !is FieldCheck.Ok) errors[m.key] = it
            }
        }
        if (errors.isNotEmpty()) {
            _state.update { it.copy(fieldErrors = errors, draftError = DraftError.Value) }
            return null
        }
        return (cal as FieldCheck.Ok).total to mac.mapValues { (_, v) -> (v as FieldCheck.Ok).total }
    }

    /** Saves the draft: create for a new one, a PATCH of the changed fields for an existing one. */
    fun save(enabledMacros: List<Metric>) {
        val d = _state.value.draft ?: return
        if (_state.value.saving) return
        val (cal, mac) = values(d, enabledMacros) ?: return
        _state.update { it.copy(saving = true) }
        viewModelScope.launch {
            try {
                if (d.id == null) {
                    apis.foods.create(input(d.name.trim(), d.emoji.trim(), cal, mac), newKey())
                } else {
                    val old = _state.value.foods.firstOrNull { it.id == d.id }
                    val patch = patchOf(old, d, cal, mac)
                    if (patch != SavedFoodPatch()) apis.foods.update(d.id, patch)
                }
                _state.update { it.copy(saving = false, draft = null) }
                load()
            } catch (e: Exception) {
                _state.update { it.copy(saving = false) }
                fail(e, if (d.id == null) SavedFoodsFail.Save else SavedFoodsFail.Update)
            }
        }
    }

    fun delete(food: SavedFood) {
        if (_state.value.busy != null) return
        _state.update { it.copy(busy = food.id) }
        viewModelScope.launch {
            try {
                apis.foods.delete(food.id)
                _state.update { s -> s.copy(busy = null, foods = s.foods.filterNot { it.id == food.id }) }
                _messages.send(SavedFoodsMessage.Deleted(food))
            } catch (e: Exception) {
                _state.update { it.copy(busy = null) }
                fail(e, SavedFoodsFail.Delete)
            }
        }
    }

    /** Undo of a delete: the food comes back with its values (a new id, as on the web). */
    suspend fun restore(food: SavedFood) {
        try {
            val mac = Metric.macros.associateWith { macroOf(food, it) }
            apis.foods.create(input(food.name, food.emoji.orEmpty(), food.calories, mac), newKey())
            load()
        } catch (e: Exception) {
            fail(e, SavedFoodsFail.Restore)
        }
    }

    private suspend fun fail(e: Exception, kind: SavedFoodsFail) {
        if (e is ApiException && e.isUnauthorized) {
            _messages.send(SavedFoodsMessage.SessionExpired)
            return
        }
        _messages.send(SavedFoodsMessage.Failed(kind, (e as? ApiException)?.message))
    }

    companion object {
        private fun opt(v: Int?): Optional<Int> = v?.let { Optional.Value(it) } ?: Optional.Absent

        fun input(name: String, emoji: String, cal: Int?, mac: Map<Metric, Int?>) = SavedFoodInput(
            name = name,
            calories = opt(cal),
            emoji = emoji.takeIf { it.isNotEmpty() }?.let { Optional.Value(it) } ?: Optional.Absent,
            protein = opt(mac[Metric.Protein]), carbs = opt(mac[Metric.Carbs]), fat = opt(mac[Metric.Fat]),
            fiber = opt(mac[Metric.Fiber]), sugar = opt(mac[Metric.Sugar]),
        )

        /** Only what differs from [old]; a value cleared to blank is sent as null. Macros not in [mac] are left alone. */
        fun patchOf(old: SavedFood?, d: FoodDraft, cal: Int?, mac: Map<Metric, Int?>): SavedFoodPatch {
            fun <T> diff(new: T?, before: T?): Optional<T> = if (old != null && new == before) Optional.Absent else Optional.Value(new)
            fun macro(m: Metric): Optional<Int> = if (m in mac) diff(mac[m], old?.let { macroOf(it, m) }) else Optional.Absent
            val name = d.name.trim()
            val emoji = d.emoji.trim().takeIf { it.isNotEmpty() }
            return SavedFoodPatch(
                name = if (old != null && name == old.name) Optional.Absent else Optional.Value(name),
                calories = diff(cal, old?.calories),
                emoji = diff(emoji, old?.emoji),
                protein = macro(Metric.Protein), carbs = macro(Metric.Carbs), fat = macro(Metric.Fat),
                fiber = macro(Metric.Fiber), sugar = macro(Metric.Sugar),
            )
        }

        /**
         * One emoji as the user sees it (the web's emoji slot): a symbol code
         * point plus only what joins onto it (variation selectors, skin tones,
         * ZWJ sequences, keycap, tags), or a flag's two regional indicators.
         */
        fun isSingleEmoji(s: String): Boolean {
            val cps = s.codePointList()
            if (cps.isEmpty()) return false
            val first = cps[0]
            if (isLetterOrDigitCodePoint(first) || isWhitespaceCodePoint(first) || first < 0x80) return false
            if (first in REGIONAL) return cps.size == 2 && cps[1] in REGIONAL
            var i = 1
            while (i < cps.size) {
                val c = cps[i]
                i += when {
                    c == 0xFE0F || c == 0xFE0E || c in 0x1F3FB..0x1F3FF || c == 0x20E3 || c in 0xE0020..0xE007F -> 1
                    c == ZWJ && i + 1 < cps.size && cps[i + 1] != ZWJ -> 2
                    else -> return false
                }
            }
            return true
        }

        private const val ZWJ = 0x200D
        private val REGIONAL = 0x1F1E6..0x1F1FF
    }
}
