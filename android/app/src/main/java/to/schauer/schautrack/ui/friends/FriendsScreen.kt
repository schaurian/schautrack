package to.schauer.schautrack.ui.friends

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SecondaryTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import to.schauer.schautrack.data.Link
import to.schauer.schautrack.data.Me
import to.schauer.schautrack.data.SchautrackApi
import to.schauer.schautrack.ui.common.EmptyHint
import to.schauer.schautrack.ui.common.ErrorText
import to.schauer.schautrack.ui.day.DayScreen
import to.schauer.schautrack.ui.day.DayViewModel
import to.schauer.schautrack.ui.settings.HomeViewModel
import to.schauer.schautrack.ui.weight.WeightScreen
import to.schauer.schautrack.ui.weight.WeightViewModel
import java.time.LocalDate

@Composable
fun FriendsScreen(vm: HomeViewModel, onOpen: (Link) -> Unit) {
    val s by vm.state.collectAsStateWithLifecycle()
    LaunchedEffect(Unit) { vm.loadLinks() }
    val links = s.links
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        item {
            Text(
                "People who share their progress with you. Link requests are managed in the web version.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        s.linksError?.let { e -> item { ErrorText(e) } }
        if (links == null) item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
        else if (links.isEmpty()) item { EmptyHint("No linked friends yet.") }
        items(links.orEmpty(), key = { it.userId }) { link ->
            val shared = listOfNotNull(
                "food".takeIf { link.sharesWithMe.nutrition },
                "weight".takeIf { link.sharesWithMe.weight },
            )
            Row(
                Modifier
                    .fillMaxWidth()
                    .clickable(enabled = shared.isNotEmpty()) { onOpen(link) }
                    .padding(vertical = 12.dp)
                    .testTag("friend-${link.userId}"),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text(link.displayName, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                    Text(
                        if (shared.isEmpty()) "Shares nothing with you yet" else "Shares ${shared.joinToString(" and ")}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            HorizontalDivider(color = MaterialTheme.colorScheme.outline)
        }
    }
}

/** A friend's shared food and weight, read-only. */
@Composable
fun FriendDetailScreen(api: SchautrackApi, me: Me, link: Link, onBack: () -> Unit) {
    val tabs = listOfNotNull("Food".takeIf { link.sharesWithMe.nutrition }, "Weight".takeIf { link.sharesWithMe.weight })
    var tab by rememberSaveable { mutableIntStateOf(0) }
    Column(Modifier.fillMaxSize()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back") }
            Text(link.displayName, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
        }
        if (tabs.size > 1) {
            SecondaryTabRow(selectedTabIndex = tab) {
                tabs.forEachIndexed { i, t -> Tab(selected = tab == i, onClick = { tab = i }, text = { Text(t) }) }
            }
        }
        when (tabs.getOrNull(tab)) {
            "Food" -> {
                val dayVm: DayViewModel = viewModel(key = "friend-day-${link.userId}") { DayViewModel(api, me, user = link.userId) }
                DayScreen(dayVm)
            }
            "Weight" -> {
                val wVm: WeightViewModel = viewModel(key = "friend-weight-${link.userId}") {
                    WeightViewModel(api, unit = "kg", today = LocalDate.parse(me.server.today), user = link.userId)
                }
                WeightScreen(wVm)
            }
        }
    }
}
