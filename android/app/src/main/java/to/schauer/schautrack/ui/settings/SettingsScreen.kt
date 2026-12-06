package to.schauer.schautrack.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import to.schauer.schautrack.ui.common.ErrorText
import to.schauer.schautrack.ui.common.OutlinedSection
import java.util.TimeZone

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(vm: HomeViewModel, serverUrl: String, onOpenWeb: () -> Unit) {
    val s by vm.state.collectAsStateWithLifecycle()
    val me = s.me ?: return
    val f = s.form
    val focus = LocalFocusManager.current
    val outlined = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.onSurface)
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        OutlinedSection {
            Text("Goals", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            OutlinedTextField(
                value = f.goal, onValueChange = { vm.onForm(f.copy(goal = it.filter(Char::isDigit))) },
                label = { Text("Daily calorie goal (kcal)") }, singleLine = true,
                supportingText = { Text("Leave empty for no goal. Macro goals are set in the web version.") },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp).testTag("settings-goal"),
            )
            Text("Weight unit", style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(top = 8.dp, bottom = 4.dp))
            SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                listOf("kg", "lb").forEachIndexed { i, unit ->
                    SegmentedButton(
                        selected = f.weightUnit == unit,
                        onClick = { vm.onForm(f.copy(weightUnit = unit)) },
                        shape = SegmentedButtonDefaults.itemShape(i, 2),
                        modifier = Modifier.testTag("unit-$unit"),
                    ) { Text(unit) }
                }
            }
            Text(
                "Changing the unit does not convert weights you already logged.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 4.dp),
            )
            OutlinedTextField(
                value = f.timezone, onValueChange = { vm.onForm(f.copy(timezone = it)) },
                label = { Text("Time zone") }, singleLine = true,
                supportingText = { Text("Decides when your day starts, e.g. Europe/Berlin.") },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp).testTag("settings-timezone"),
            )
            val deviceTz = TimeZone.getDefault().id
            if (deviceTz != f.timezone) {
                TextButton(onClick = { vm.onForm(f.copy(timezone = deviceTz)) }) { Text("Use this device's time zone ($deviceTz)") }
            }
            s.settingsError?.let { ErrorText(it) }
            s.savedMessage?.let { Text(it, style = MaterialTheme.typography.bodyMedium) }
            Button(onClick = { focus.clearFocus(); vm.saveSettings() }, enabled = !s.saving, modifier = Modifier.fillMaxWidth().height(48.dp).padding(top = 4.dp).testTag("settings-save")) {
                if (s.saving) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                else Text("Save settings")
            }
        }

        OutlinedSection {
            Text("Account", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            Text(me.user.email, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.padding(top = 8.dp))
            Text(
                "$serverUrl · server ${me.server.version}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            OutlinedButton(onClick = onOpenWeb, colors = outlined, modifier = Modifier.fillMaxWidth().padding(top = 12.dp).testTag("open-web")) {
                Text("Open web version")
            }
            Text(
                "Todos, notes, saved foods, the weight plan, friend requests and security settings are in the web version.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 4.dp),
            )
            OutlinedButton(onClick = vm::signOut, colors = outlined, enabled = !s.signingOut, modifier = Modifier.fillMaxWidth().padding(top = 12.dp).testTag("sign-out")) {
                Text(if (s.signingOut) "Signing out…" else "Sign out")
            }
        }
    }
}
