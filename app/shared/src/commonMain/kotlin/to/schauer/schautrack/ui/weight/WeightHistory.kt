package to.schauer.schautrack.ui.weight

import to.schauer.schautrack.resources.*
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import to.schauer.schautrack.data.model.ServerEvent
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.api.WeightApi
import to.schauer.schautrack.data.model.Weight
import to.schauer.schautrack.ui.design.EmptyState
import to.schauer.schautrack.ui.design.ErrorState
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.PageSkeleton
import to.schauer.schautrack.ui.design.PageSkeletonVariant
import to.schauer.schautrack.ui.design.StAlertDialog
import to.schauer.schautrack.ui.design.StHelperText
import to.schauer.schautrack.ui.design.StIconButton
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.design.StSheet
import to.schauer.schautrack.ui.plan.AppText
import to.schauer.schautrack.ui.plan.fmtDay
import to.schauer.schautrack.ui.plan.fmtDecimal
import to.schauer.schautrack.ui.theme.LocalStColors

data class WeightHistoryState(
    val readings: List<Weight> = emptyList(),
    val loading: Boolean = true,
    val loadError: String? = null,
    val error: String? = null,
    val confirmDelete: Weight? = null,
    val deleting: Boolean = false,
)

/**
 * The moved weight history (the old Weight tab's 120-reading list), newest
 * first, with delete. Logging a weight is Today's weight row (L1).
 */
class WeightHistoryViewModel(private val api: WeightApi, private val onChanged: () -> Unit = {}) : ViewModel() {
    private val _state = MutableStateFlow(WeightHistoryState())
    val state: StateFlow<WeightHistoryState> = _state.asStateFlow()

    init {
        load()
    }

    private var shown = false

    /**
     * The sheet was shown. The ViewModel outlives the sheet (it lives in the session's
     * store), so every show after the first re-reads: a weight logged since is listed.
     */
    fun onShown() {
        if (shown) load() else shown = true
    }

    /** A live event: a resync, or a weight change of [userId] (sent as `entry-change`). */
    fun onEvent(e: ServerEvent, userId: Long) {
        if (e.isResync || (e.name == "entry-change" && (e.sourceUserId == null || e.sourceUserId == userId))) load()
    }

    fun load() {
        _state.update { it.copy(loading = true, loadError = null) }
        viewModelScope.launch {
            try {
                val list = api.list(limit = LIMIT).sortedByDescending { it.date }
                _state.update { it.copy(readings = list, loading = false) }
            } catch (e: ApiException) {
                _state.update { it.copy(loading = false, loadError = e.message ?: "") }
            }
        }
    }

    fun askDelete(w: Weight) = _state.update { it.copy(confirmDelete = w, error = null) }
    fun cancelDelete() = _state.update { it.copy(confirmDelete = null) }

    fun confirmDelete() {
        val w = _state.value.confirmDelete ?: return
        if (_state.value.deleting) return
        _state.update { it.copy(deleting = true) }
        viewModelScope.launch {
            try {
                api.delete(kotlinx.datetime.LocalDate.parse(w.date))
                _state.update { s -> s.copy(readings = s.readings.filterNot { it.date == w.date }, deleting = false, confirmDelete = null) }
                onChanged()
            } catch (e: ApiException) {
                _state.update { it.copy(deleting = false, confirmDelete = null, error = e.message) }
            }
        }
    }

    companion object {
        const val LIMIT = 120
    }
}

/** Plan → History: the list in a sheet. [onChanged] refetches the plan after a delete. */
@Composable
fun WeightHistorySheet(
    api: WeightApi,
    unit: String,
    userId: Long,
    events: Flow<ServerEvent>,
    onDismiss: () -> Unit,
    onChanged: () -> Unit,
) {
    val vm: WeightHistoryViewModel = viewModel(key = "weight-history") { WeightHistoryViewModel(api, onChanged) }
    LaunchedEffect(vm) { vm.onShown() }
    LaunchedEffect(vm, events, userId) { events.collect { vm.onEvent(it, userId) } }
    val s by vm.state.collectAsStateWithLifecycle()
    val c = LocalStColors.current
    StSheet(onDismissRequest = onDismiss, title = stringResource(Res.string.weight_history_title), testTag = "weight-history") {
        when {
            s.loading && s.readings.isEmpty() -> PageSkeleton(PageSkeletonVariant.List)
            s.loadError != null && s.readings.isEmpty() -> ErrorState(onRetry = vm::load, detail = s.loadError)
            s.readings.isEmpty() -> EmptyState(LucideIcons.Inbox, stringResource(Res.string.weight_history_empty))
            else -> Column {
                s.readings.forEachIndexed { i, w ->
                    if (i > 0) StSeparator()
                    Row(
                        Modifier.fillMaxWidth().heightIn(min = 48.dp).padding(vertical = 4.dp).testTag("weight-row-${w.date}"),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(fmtDay(w.date), style = MaterialTheme.typography.bodyMedium, color = c.foreground)
                            w.bodyFat?.let { Text("${fmtDecimal(it)} %", style = MaterialTheme.typography.bodySmall, color = c.mutedFg) }
                        }
                        Text(
                            "${fmtDecimal(w.weight)} ${w.unit.ifEmpty { unit }}", style = MaterialTheme.typography.bodyLarge,
                            color = c.foreground, modifier = Modifier.padding(end = 4.dp),
                        )
                        StIconButton(
                            LucideIcons.Trash, stringResource(Res.string.dashboard__weight_deleteentrytitle), { vm.askDelete(w) },
                            modifier = Modifier.testTag("weight-delete-${w.date}"),
                        )
                    }
                }
            }
        }
        s.error?.let { StHelperText(it, isError = true) }
    }
    s.confirmDelete?.let { w ->
        StAlertDialog(
            title = stringResource(Res.string.dashboard__weight_deleteentrytitle),
            text = "${fmtDay(w.date)} · ${fmtDecimal(w.weight)} ${w.unit.ifEmpty { unit }}",
            confirmLabel = stringResource(Res.string.dashboard__weight_deletebutton),
            onConfirm = vm::confirmDelete, onDismissRequest = vm::cancelDelete, destructive = true, loading = s.deleting,
        )
    }
}
