package to.schauer.schautrack.ui.settings.sections

import android.app.LocaleManager
import android.content.Context
import android.os.Build
import android.os.LocaleList
import androidx.annotation.StringRes
import androidx.appcompat.app.AppCompatDelegate
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.core.os.LocaleListCompat
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import to.schauer.schautrack.R
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.api.MeApi
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.MePatch
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.StHelperText
import to.schauer.schautrack.ui.design.StLabel
import to.schauer.schautrack.ui.design.StSelect
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.design.StSheet
import to.schauer.schautrack.ui.design.StTextField
import to.schauer.schautrack.ui.design.StToggleGroup
import to.schauer.schautrack.ui.design.stFieldBorder
import to.schauer.schautrack.ui.design.stFieldFill
import to.schauer.schautrack.ui.plan.AppText
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.shell.ThemeController
import to.schauer.schautrack.ui.theme.DarkBasePresets
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius
import to.schauer.schautrack.ui.theme.StSize
import to.schauer.schautrack.ui.theme.ThemePref
import to.schauer.schautrack.ui.theme.clampDarkBase
import java.time.ZoneId

/** The web's SUPPORTED_LANGUAGES: code and endonym, `en` first, the rest by endonym. */
val SUPPORTED_LANGUAGES: List<Pair<String, String>> = listOf(
    "en" to "English", "de" to "Deutsch", "es" to "Español", "fr" to "Français",
    "it" to "Italiano", "nl" to "Nederlands", "pl" to "Polski", "pt" to "Português",
)

/** The three dark-base presets (Decided question 3), in the picker's order. */
enum class DarkBaseOption(val color: Color, @param:StringRes val label: Int) {
    PureBlack(DarkBasePresets[0], R.string.theme_base_black),
    DarkGrey(DarkBasePresets[1], R.string.theme_base_dark_grey),
    Graphite(DarkBasePresets[2], R.string.theme_base_graphite),
    ;

    companion object {
        /** The preset [c] is, or null for a custom stored base. */
        fun of(c: Color): DarkBaseOption? = entries.firstOrNull { clampDarkBase(it.color) == clampDarkBase(c) }
    }
}

/** Applies a dark-background pick to the per-device theme; it shows live. */
fun pickDarkBase(theme: ThemeController, option: DarkBaseOption) = theme.updateDarkBase(option.color)

/**
 * IANA region zones for the picker (Region/City plus UTC): the server's
 * `ValidTimezone` accepts these; legacy aliases like "US/Pacific" are left out
 * as the web's list does.
 */
fun timezoneChoices(all: Set<String> = ZoneId.getAvailableZoneIds()): List<String> {
    val region = Regex("^(Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific)/[A-Za-z0-9_+\\-/]+$")
    return (all.filter { region.matches(it) } + "UTC").distinct().sorted()
}

/** [choices] containing [query] (case-insensitive; space matches underscore). */
fun filterTimezones(choices: List<String>, query: String): List<String> {
    val q = query.trim().replace(' ', '_')
    return if (q.isEmpty()) choices else choices.filter { it.contains(q, ignoreCase = true) }
}

data class PreferencesState(
    val weightUnit: String,
    val timezone: String,
    /** null = Automatic (follow the device). */
    val language: String?,
    val saving: Boolean = false,
    val error: String? = null,
)

/**
 * Settings → Preferences' server half: weight unit, timezone and language,
 * each saved on its own as soon as it is picked (a PATCH /me with that one
 * key). The echo goes to [echoes]; a failed save reverts the field.
 */
class PreferencesViewModel(private val api: MeApi, initial: Me) : ViewModel() {
    private val _state = MutableStateFlow(fromMe(initial))
    val state: StateFlow<PreferencesState> = _state.asStateFlow()

    private val _echoes = MutableSharedFlow<Me>(extraBufferCapacity = 8)
    val echoes: SharedFlow<Me> = _echoes.asSharedFlow()

    /**
     * A language the server has stored: the app switches locale only then. The switch recreates
     * the activity, so doing it on pick would race the PATCH (and the echo to the shell).
     */
    private val _languageSaved = MutableSharedFlow<String?>(replay = 1)
    val languageSaved: SharedFlow<String?> = _languageSaved.asSharedFlow()

    private fun fromMe(me: Me) = PreferencesState(me.user.weightUnit, me.user.timezone, me.user.language?.takeIf { it.isNotEmpty() })

    private fun send(next: PreferencesState, patch: MePatch) {
        val before = _state.value
        _state.value = next.copy(saving = true, error = null)
        viewModelScope.launch {
            try {
                val echo = api.patch(patch)
                _state.value = fromMe(echo)
                _echoes.tryEmit(echo)
                val lang = patch.language
                if (lang is Optional.Value) _languageSaved.tryEmit(lang.v)
            } catch (e: ApiException) {
                _state.value = before.copy(saving = false, error = e.message)
            }
        }
    }

    fun setWeightUnit(unit: String) {
        if (unit == _state.value.weightUnit) return
        send(_state.value.copy(weightUnit = unit), MePatch(weightUnit = Optional.Value(unit)))
    }

    fun setTimezone(tz: String) {
        if (tz == _state.value.timezone) return
        send(_state.value.copy(timezone = tz), MePatch(timezone = Optional.Value(tz)))
    }

    /** [code] null = Automatic, sent as `null` (clears the stored override). */
    fun setLanguage(code: String?) {
        if (code == _state.value.language) return
        send(_state.value.copy(language = code), MePatch(language = Optional.Value(code)))
    }

    /** Clears the replayed language once applied, so a recreated screen does not apply it again. */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    fun languageApplied() = _languageSaved.resetReplayCache()

    fun onExternalMe(me: Me) {
        if (!_state.value.saving) _state.update { fromMe(me).copy(error = it.error) }
    }
}

/**
 * Applies the app language the way the web's i18n.changeLanguage does; null = follow the device.
 * API 33+ goes to the framework LocaleManager directly: AppCompatDelegate only forwards there
 * when an AppCompatActivity is alive, and MainActivity is a ComponentActivity (a silent no-op).
 */
private fun applyAppLanguage(context: Context, code: String?) {
    if (Build.VERSION.SDK_INT >= 33) {
        context.getSystemService(LocaleManager::class.java).applicationLocales =
            if (code == null) LocaleList.getEmptyLocaleList() else LocaleList.forLanguageTags(code)
    } else {
        AppCompatDelegate.setApplicationLocales(if (code == null) LocaleListCompat.getEmptyLocaleList() else LocaleListCompat.forLanguageTags(code))
    }
}

/**
 * Settings → Preferences (L4): weight unit, timezone, language, and the per-device theme and dark background through [theme].
 * Laid out as the web's two cards: Theme (plus the app's Dark background), then Language & region.
 */
@Composable
fun PreferencesSection(
    apis: Apis,
    me: Me,
    nav: NavState,
    theme: ThemeController,
    onMeChanged: (Me) -> Unit,
    onSessionExpired: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val vm: PreferencesViewModel = viewModel(key = "settings-preferences-${me.user.id}") { PreferencesViewModel(apis.me, me) }
    val s by vm.state.collectAsStateWithLifecycle()
    val onMe by rememberUpdatedState(onMeChanged)
    LaunchedEffect(vm) { vm.echoes.collect { onMe(it) } }
    LaunchedEffect(me) { vm.onExternalMe(me) }
    var tzOpen by rememberSaveable { mutableStateOf(false) }
    val context = LocalContext.current
    LaunchedEffect(vm) { vm.languageSaved.collect { applyAppLanguage(context, it); vm.languageApplied() } }

    Column(modifier.fillMaxWidth().testTag("settings-preferences"), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        StCard(Modifier.testTag("theme-settings-card")) {
            Field(stringResource(R.string.common__theme_label)) {
                StToggleGroup(
                    selected = theme.pref,
                    items = listOf(
                        ThemePref.Light to stringResource(R.string.common__theme_light),
                        ThemePref.Dark to stringResource(R.string.common__theme_dark),
                        ThemePref.System to stringResource(R.string.common__theme_system),
                    ),
                    onSelect = theme::updatePref,
                    testTagPrefix = "pref-theme",
                )
            }
            Field(stringResource(R.string.theme_dark_background)) {
                StToggleGroup(
                    selected = DarkBaseOption.of(theme.darkBase),
                    items = DarkBaseOption.entries.map { it to stringResource(it.label) },
                    onSelect = { pickDarkBase(theme, it) },
                    testTagPrefix = "pref-dark-base",
                )
            }
        }
        StCard(Modifier.testTag("language-region-card"), title = stringResource(R.string.settings__sections_languageregion)) {
            val auto = stringResource(R.string.settings__i18n_automatic)
            StSelect(
                value = s.language,
                options = listOf<Pair<String?, String>>(null to auto) + SUPPORTED_LANGUAGES,
                onSelect = vm::setLanguage,
                label = stringResource(R.string.settings__i18n_language),
                testTag = "pref-language",
            )
            StSeparator()
            StSelect(
                value = s.weightUnit,
                options = listOf(
                    "kg" to stringResource(R.string.settings__preferences_weightunit_kg),
                    "lb" to stringResource(R.string.settings__preferences_weightunit_lb),
                ),
                onSelect = vm::setWeightUnit,
                label = stringResource(R.string.settings__preferences_weightunit_label),
                testTag = "pref-weight-unit",
            )
            StSeparator()
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                StLabel(stringResource(R.string.settings__preferences_timezone_label))
                FieldButton(s.timezone, Modifier.testTag("pref-timezone")) { tzOpen = true }
            }
            s.error?.let { StHelperText(it, isError = true) }
        }
    }
    if (tzOpen) {
        TimezoneSheet(
            current = s.timezone,
            onPick = { tz -> tzOpen = false; vm.setTimezone(tz) },
            onDismiss = { tzOpen = false },
        )
    }
}

@Composable
private fun Field(label: String, content: @Composable () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(label, style = MaterialTheme.typography.labelLarge, color = LocalStColors.current.foreground)
        content()
    }
}

/** A Select-shaped trigger that opens a sheet instead of a menu (the timezone list is long). */
@Composable
private fun FieldButton(text: String, modifier: Modifier = Modifier, onClick: () -> Unit) {
    val c = LocalStColors.current
    val shape = RoundedCornerShape(StRadius.md)
    Row(
        modifier.fillMaxWidth().heightIn(min = StSize.control).background(stFieldFill(c), shape)
            .border(1.dp, stFieldBorder(c, false, false), shape)
            .clickable(role = Role.DropdownList, onClick = onClick).padding(horizontal = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(text, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge, color = c.foreground, maxLines = 1)
        Icon(LucideIcons.ChevronDown, contentDescription = null, tint = c.mutedFg, modifier = Modifier.size(16.dp))
    }
}

/** Search the zone list, or take the device's zone. Shows at most 60 matches; typing narrows it. */
@Composable
private fun TimezoneSheet(current: String, onPick: (String) -> Unit, onDismiss: () -> Unit) {
    val c = LocalStColors.current
    val choices = remember { timezoneChoices() }
    var query by rememberSaveable { mutableStateOf("") }
    val device = remember { ZoneId.systemDefault().id }
    StSheet(onDismissRequest = onDismiss, title = stringResource(R.string.settings__preferences_timezone_label), testTag = "timezone-sheet") {
        StButton(
            AppText.useDeviceTimezone(device), { onPick(device) }, Modifier.fillMaxWidth().testTag("timezone-device"),
            variant = StButtonVariant.Outline, icon = LucideIcons.Clock,
        )
        StTextField(
            query, { query = it }, placeholder = stringResource(R.string.dashboard__savedfoods_searchplaceholder),
            leading = { Icon(LucideIcons.Search, contentDescription = null, tint = c.mutedFg, modifier = Modifier.size(16.dp)) },
            fieldModifier = Modifier.testTag("timezone-search"),
        )
        Column {
            for (tz in filterTimezones(choices, query).take(60)) {
                Row(
                    Modifier.fillMaxWidth().heightIn(min = StSize.control).clickable { onPick(tz) }.padding(horizontal = 8.dp)
                        .testTag("timezone-option-$tz"),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(tz, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, color = c.foreground)
                    if (tz == current) Icon(LucideIcons.Check, contentDescription = null, tint = c.foreground, modifier = Modifier.size(16.dp))
                }
            }
        }
    }
}
