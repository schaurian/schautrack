package to.schauer.schautrack.ui.shell

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.Color
import to.schauer.schautrack.data.SessionStore
import to.schauer.schautrack.ui.theme.DarkBase
import to.schauer.schautrack.ui.theme.SchautrackTheme
import to.schauer.schautrack.ui.theme.ThemePref
import to.schauer.schautrack.ui.theme.clampDarkBase
import to.schauer.schautrack.ui.theme.parseHexColor
import to.schauer.schautrack.ui.theme.toHex

/**
 * The per-device theme choice (Decided question 4): `schautrack.theme`
 * (light|dark|system) and `schautrack.darkBase` (#RRGGBB) in [store], never on
 * the server. MainActivity wraps the app in [AppTheme];
 * Settings → Preferences (L4) calls the setters, which apply live.
 */
class ThemeController(private val store: SessionStore) {
    var pref: ThemePref by mutableStateOf(ThemePref.parse(store.themePref))
        private set

    /** Always a clamped grey; a malformed stored value falls back to [DarkBase]. */
    var darkBase: Color by mutableStateOf(parseHexColor(store.darkBase)?.let(::clampDarkBase) ?: DarkBase)
        private set

    fun updatePref(p: ThemePref) {
        store.themePref = p.key
        pref = p
    }

    fun updateDarkBase(c: Color) {
        val v = clampDarkBase(c)
        store.darkBase = v.toHex()
        darkBase = v
    }
}

/** The app's theme from the device's stored preference and dark base: what MainActivity draws with. */
@Composable
fun AppTheme(theme: ThemeController, content: @Composable () -> Unit) =
    SchautrackTheme(pref = theme.pref, darkBase = theme.darkBase, content = content)
