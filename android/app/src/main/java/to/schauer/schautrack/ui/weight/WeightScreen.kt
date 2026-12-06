package to.schauer.schautrack.ui.weight

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowLeft
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import to.schauer.schautrack.data.Weight
import to.schauer.schautrack.ui.common.EmptyHint
import to.schauer.schautrack.ui.common.ErrorText
import to.schauer.schautrack.ui.common.OutlinedSection
import to.schauer.schautrack.ui.common.dayLabel
import to.schauer.schautrack.ui.common.formatWeight
import java.time.LocalDate

@Composable
fun WeightScreen(vm: WeightViewModel, modifier: Modifier = Modifier, title: String? = null) {
    val s by vm.state.collectAsStateWithLifecycle()
    LazyColumn(
        modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        title?.let { t -> item { Text(t, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold) } }
        if (!s.readOnly) item { LogWeightCard(s, vm) }
        item {
            OutlinedSection {
                Text("Last 90 days", style = MaterialTheme.typography.titleSmall)
                val since = s.today.minusDays(90).toString()
                WeightChart(s.readings.filter { it.date >= since }, Modifier.fillMaxWidth().height(160.dp).padding(top = 8.dp).testTag("weight-chart"))
            }
        }
        s.error?.let { e -> item { ErrorText(e) } }
        if (s.loading && s.readings.isEmpty()) item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
        if (!s.loading && s.readings.isEmpty()) item { EmptyHint("No weight logged yet.") }
        items(s.readings, key = { it.date }) { r ->
            Row(Modifier.fillMaxWidth().padding(vertical = 4.dp).testTag("weight-${r.date}"), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("${formatWeight(r.weight)} ${r.unit}", style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
                    Text(
                        dayLabel(LocalDate.parse(r.date), s.today) + (r.bodyFat?.let { " · ${formatWeight(it)} % body fat" } ?: ""),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (!s.readOnly) {
                    IconButton(onClick = { vm.delete(r) }) {
                        Icon(Icons.Default.Delete, contentDescription = "Delete reading", tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            HorizontalDivider(color = MaterialTheme.colorScheme.outline)
        }
    }
}

@Composable
private fun LogWeightCard(s: WeightState, vm: WeightViewModel) {
    val focus = LocalFocusManager.current
    OutlinedSection {
        Text("Log weight", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = { vm.onDate(s.inputDate.minusDays(1)) }) {
                Icon(Icons.AutoMirrored.Filled.KeyboardArrowLeft, contentDescription = "Earlier day")
            }
            Text(dayLabel(s.inputDate, s.today), modifier = Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
            IconButton(onClick = { vm.onDate(s.inputDate.plusDays(1)) }, enabled = s.inputDate < s.today) {
                Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = "Later day")
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = s.input, onValueChange = vm::onInput,
                label = { Text("Weight (${s.unit})") }, singleLine = true, enabled = !s.saving,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal, imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = { focus.clearFocus(); vm.save() }),
                modifier = Modifier.weight(1f).testTag("weight-input"),
            )
            Button(onClick = { focus.clearFocus(); vm.save() }, enabled = !s.saving, modifier = Modifier.padding(top = 8.dp).height(56.dp).testTag("weight-save")) {
                if (s.saving) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                else Text("Save")
            }
        }
    }
}

/** A plain line chart, oldest left. Monochrome: the line is onSurface, the grid outline gray. */
@Composable
fun WeightChart(readings: List<Weight>, modifier: Modifier = Modifier) {
    val line = MaterialTheme.colorScheme.onSurface
    val grid = MaterialTheme.colorScheme.outline
    val points = readings.sortedBy { it.date }
    if (points.size < 2) {
        Text(
            if (points.isEmpty()) "Log a weight to see the chart." else "Log one more day to see a trend.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(vertical = 24.dp),
        )
        return
    }
    val min = points.minOf { it.weight }
    val max = points.maxOf { it.weight }
    Column {
        Row(Modifier.fillMaxWidth()) {
            Text("${formatWeight(min)}–${formatWeight(max)} ${points.last().unit}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Canvas(modifier) {
            val first = LocalDate.parse(points.first().date).toEpochDay()
            val last = LocalDate.parse(points.last().date).toEpochDay()
            val spanX = (last - first).coerceAtLeast(1).toFloat()
            val pad = ((max - min) * 0.1).coerceAtLeast(0.5)
            val lo = min - pad
            val spanY = (max + pad - lo).toFloat()
            for (i in 0..2) {
                val y = size.height * i / 2f
                drawLine(grid, Offset(0f, y), Offset(size.width, y), strokeWidth = 1f)
            }
            val path = Path()
            points.forEachIndexed { i, p ->
                val x = (LocalDate.parse(p.date).toEpochDay() - first) / spanX * size.width
                val y = size.height - ((p.weight - lo).toFloat() / spanY) * size.height
                if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
                drawCircle(line, radius = 3.dp.toPx(), center = Offset(x, y))
            }
            drawPath(path, line, style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round))
        }
    }
}
