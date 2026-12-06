package to.schauer.schautrack.ui.day

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowLeft
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Add
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import to.schauer.schautrack.data.DayTotals
import to.schauer.schautrack.data.Entry
import to.schauer.schautrack.data.MacroKind
import to.schauer.schautrack.ui.common.EmptyHint
import to.schauer.schautrack.ui.common.ErrorText
import to.schauer.schautrack.ui.common.OutlinedSection
import to.schauer.schautrack.ui.common.dayLabel
import to.schauer.schautrack.ui.theme.LocalMacroShades

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DayScreen(vm: DayViewModel, modifier: Modifier = Modifier, title: String? = null) {
    val s by vm.state.collectAsStateWithLifecycle()
    Scaffold(
        modifier = modifier,
        contentWindowInsets = WindowInsets(0, 0, 0, 0),
        floatingActionButton = {
            if (!s.readOnly) {
                FloatingActionButton(
                    onClick = vm::openNew,
                    containerColor = MaterialTheme.colorScheme.primary,
                    contentColor = MaterialTheme.colorScheme.onPrimary,
                    modifier = Modifier.testTag("add-entry"),
                ) { Icon(Icons.Default.Add, contentDescription = "Add entry") }
            }
        },
    ) { inner ->
        PullToRefreshBox(isRefreshing = s.loading && s.entries.isNotEmpty(), onRefresh = vm::load, modifier = Modifier.padding(inner)) {
            LazyColumn(
                Modifier.fillMaxSize(),
                contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 96.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                title?.let { t -> item { Text(t, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold) } }
                item {
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        IconButton(onClick = vm::previousDay, modifier = Modifier.testTag("prev-day")) {
                            Icon(Icons.AutoMirrored.Filled.KeyboardArrowLeft, contentDescription = "Previous day")
                        }
                        Text(
                            dayLabel(s.date, s.today),
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.weight(1f).testTag("day-label"),
                        )
                        if (s.date != s.today) TextButton(onClick = vm::goToToday) { Text("Today") }
                        IconButton(onClick = vm::nextDay, modifier = Modifier.testTag("next-day")) {
                            Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = "Next day")
                        }
                    }
                }
                item { TotalsCard(s.totals, s.goal, s.showMacros || s.totals.macros.isNotEmpty()) }
                s.error?.let { e -> item { ErrorText(e) } }
                if (!s.loading && s.entries.isEmpty() && s.error == null) {
                    item { EmptyHint(if (s.readOnly) "Nothing logged on this day." else "Nothing logged yet. Tap + to add an entry.") }
                }
                if (s.loading && s.entries.isEmpty()) {
                    item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
                }
                items(s.entries, key = { it.id }) { entry ->
                    EntryRow(entry, onClick = if (s.readOnly) null else ({ vm.openEdit(entry) }))
                    HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                }
            }
        }
    }
    s.editor?.let { ed ->
        EntryEditorSheet(
            editor = ed,
            autoCalc = s.autoCalc,
            showMacros = s.showMacros,
            aiAvailable = s.aiAvailable,
            onForm = vm::onForm,
            onSave = vm::save,
            onDelete = { ed.editing?.let(vm::delete) },
            onDismiss = vm::closeEditor,
            onPhoto = vm::estimate,
            onPhotoError = vm::imageFailed,
        )
    }
}

@Composable
private fun TotalsCard(totals: DayTotals, goal: Int?, showMacros: Boolean) {
    OutlinedSection(Modifier.testTag("totals")) {
        Row(verticalAlignment = Alignment.Bottom) {
            Text("${totals.calories}", style = MaterialTheme.typography.displaySmall, fontWeight = FontWeight.Bold, modifier = Modifier.testTag("total-kcal"))
            Spacer(Modifier.width(6.dp))
            Text(
                if (goal != null) "/ $goal kcal" else "kcal",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(bottom = 6.dp),
            )
        }
        if (goal != null && goal > 0) {
            Spacer(Modifier.height(8.dp))
            LinearProgressIndicator(
                progress = { (totals.calories.toFloat() / goal).coerceIn(0f, 1f) },
                modifier = Modifier.fillMaxWidth().height(8.dp).clip(CircleShape),
                color = MaterialTheme.colorScheme.primary,
                trackColor = MaterialTheme.colorScheme.surfaceContainerHighest,
                drawStopIndicator = {},
            )
            Spacer(Modifier.height(6.dp))
            val left = goal - totals.calories
            Text(
                if (left >= 0) "$left kcal left" else "${-left} kcal over goal",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (showMacros) {
            Spacer(Modifier.height(12.dp))
            MacroRow(totals.macros)
        }
    }
}

/** Macro totals, told apart by gray shade (swatch), never by hue. */
@Composable
fun MacroRow(macros: Map<MacroKind, Int>) {
    val shades = LocalMacroShades.current
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        for (kind in MacroKind.entries) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(8.dp).clip(CircleShape).background(shades[kind.ordinal]))
                    Spacer(Modifier.width(4.dp))
                    Text(kind.label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Text(macros[kind]?.let { "$it g" } ?: "–", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
            }
        }
    }
}

@Composable
private fun EntryRow(entry: Entry, onClick: (() -> Unit)?) {
    Row(
        Modifier
            .fillMaxWidth()
            .let { if (onClick != null) it.clickable(onClick = onClick) else it }
            .padding(vertical = 8.dp)
            .testTag("entry-${entry.id}"),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                entry.name?.takeIf { it.isNotBlank() } ?: "Entry",
                style = MaterialTheme.typography.bodyLarge,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            val macroText = MacroKind.entries.mapNotNull { k -> entry.macros[k]?.let { "${k.label.first()} $it" } }.joinToString(" · ")
            Text(
                listOf(entry.localTime, macroText).filter { it.isNotBlank() }.joinToString("  ·  "),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Text("${entry.calories} kcal", style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
    }
}
