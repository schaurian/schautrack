package to.schauer.schautrack.ui.weight

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.SchautrackApi
import to.schauer.schautrack.data.Weight
import java.time.LocalDate

data class WeightState(
    val readings: List<Weight> = emptyList(),
    val unit: String,
    val today: LocalDate,
    val input: String = "",
    val inputDate: LocalDate,
    val loading: Boolean = true,
    val saving: Boolean = false,
    val error: String? = null,
    val readOnly: Boolean = false,
)

/** Weight readings, newest first; one per day. [user] set = a linked account's, read-only. */
class WeightViewModel(
    private val api: SchautrackApi,
    unit: String,
    today: LocalDate,
    private val user: Long? = null,
    private val onUnauthorized: () -> Unit = {},
) : ViewModel() {

    private val _state = MutableStateFlow(WeightState(unit = unit, today = today, inputDate = today, readOnly = user != null))
    val state: StateFlow<WeightState> = _state.asStateFlow()

    init {
        load()
    }

    fun onInput(v: String) = _state.update { it.copy(input = v, error = null) }
    fun onDate(d: LocalDate) = _state.update { it.copy(inputDate = if (d.isAfter(it.today)) it.today else d, error = null) }

    fun load() {
        _state.update { it.copy(loading = true, error = null) }
        viewModelScope.launch {
            try {
                val list = api.weights(user, 120)
                _state.update { s -> s.copy(readings = list, loading = false, unit = list.firstOrNull()?.unit ?: s.unit) }
            } catch (e: ApiException) {
                if (e.isUnauthorized) onUnauthorized()
                _state.update { it.copy(loading = false, error = e.message) }
            }
        }
    }

    fun save() {
        val s = _state.value
        if (s.readOnly || s.saving) return
        val value = parseWeight(s.input) ?: return _state.update { it.copy(error = "Enter a weight, e.g. 72.5.") }
        _state.update { it.copy(saving = true, error = null) }
        viewModelScope.launch {
            try {
                val saved = api.putWeight(s.inputDate.toString(), value)
                _state.update { st ->
                    val others = st.readings.filterNot { it.date == saved.date }
                    st.copy(
                        saving = false,
                        input = "",
                        readings = (others + saved).sortedByDescending { it.date },
                    )
                }
            } catch (e: ApiException) {
                if (e.isUnauthorized) onUnauthorized()
                _state.update { it.copy(saving = false, error = e.message) }
            }
        }
    }

    fun delete(reading: Weight) {
        if (_state.value.readOnly) return
        viewModelScope.launch {
            try {
                api.deleteWeight(reading.date)
                _state.update { st -> st.copy(readings = st.readings.filterNot { it.date == reading.date }) }
            } catch (e: ApiException) {
                if (e.isUnauthorized) onUnauthorized()
                _state.update { it.copy(error = e.message) }
            }
        }
    }

    companion object {
        /** Accepts "72.5" and "72,5"; rejects zero, negatives and absurd values. */
        fun parseWeight(raw: String): Double? {
            val v = raw.trim().replace(',', '.').toDoubleOrNull() ?: return null
            return v.takeIf { it > 0 && it < 1500 }
        }
    }
}
