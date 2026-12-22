package to.schauer.schautrack.ui.shell

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshots.SnapshotStateList
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.createSavedStateHandle
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.serialization.Serializable
import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.http.StepUpRequired

/** The four bottom tabs, in the web's order (redesign Decided question 10). Admin is a row in Account. */
enum class Tab { Today, Plan, Settings, Account }

/** The admin page's tabs (L7). */
enum class AdminSection { Users, Invites, Settings }

/** The pre-auth screens next to Login (L6). */
enum class AuthScreen { Register, VerifyEmail, ForgotPassword, ResetPassword, LostTwoFactor }

/** A page pushed on top of a tab's root. [Root] is the tab's own page. */
sealed interface Route {
    data object Root : Route
    data class Admin(val section: AdminSection = AdminSection.Users) : Route
    data class Auth(val screen: AuthScreen) : Route
}

/**
 * A sheet or dialog shown over the current page. Open on purpose: each lane
 * declares its own overlays in its own files and renders them where it owns
 * the page; the shell renders [AddFoodOverlay] and [StepUpOverlay] itself
 * because they are opened from more than one place.
 */
interface Overlay

/** The Add food sheet (L2) for [date] (`YYYY-MM-DD`, the day being viewed). */
data class AddFoodOverlay(val date: String) : Overlay

/**
 * The step-up sheet (L7) for a call that threw [required]; [onDone] runs with
 * true after a successful confirmation (retry the call once) or false on cancel.
 */
class StepUpOverlay(val required: StepUpRequired, val onDone: (Boolean) -> Unit) : Overlay

/**
 * The app's typed back stack (no Navigation-Compose): one [Route] stack per
 * tab plus a stack of overlays. Snapshot state, so composables reading it
 * recompose; plain enough to unit-test on the JVM.
 *
 * System Back: closes the top overlay, else pops the current tab's route, else
 * switches to Today, else is not handled (the activity finishes).
 *
 * Every change is handed to [onSave] as [encode]d text, and [restore] rebuilds the
 * state from it, so the tab, the pushed routes, an open Add food sheet (with its
 * date) and what screens [keep] (the viewed day, the Add food draft) survive the
 * process being killed in the background. A step-up sheet does not: it holds a
 * callback into a ViewModel that died with the process.
 */
class NavState(initial: Tab = Tab.Today, private val onSave: (String) -> Unit = {}) {
    var tab by mutableStateOf(initial)
        private set

    private val stacks: Map<Tab, SnapshotStateList<Route>> = Tab.entries.associateWith { mutableStateListOf() }
    private val overlays = mutableStateListOf<Overlay>()

    /** Small values screens keep across process death; see [keep]. Not snapshot state: read once on create. */
    private val kept = mutableMapOf<String, String>()

    /** What a screen [keep]s under [key] (null when nothing is kept). */
    fun kept(key: String): String? = kept[key]

    /** Keeps [value] under [key] across process death (null forgets it). Cleared with [reset] (sign-out). */
    fun keep(key: String, value: String?) {
        if (kept[key] == value) return
        if (value == null) kept.remove(key) else kept[key] = value
        save()
    }

    private fun save() = onSave(encode())

    /** The state as text, for a saved-state Bundle (strings only, so every platform can hold it). */
    fun encode(): String = ApiJson.encodeToString(
        SavedNav.serializer(),
        SavedNav(
            tab = tab.name,
            routes = stacks.filterValues { it.isNotEmpty() }.map { (t, s) -> t.name to s.mapNotNull(::encodeRoute) }.toMap(),
            addFood = overlays.filterIsInstance<AddFoodOverlay>().map { it.date },
            kept = kept.toMap(),
        ),
    )

    /** The page on top of the current tab: [Route.Root] when nothing is pushed. */
    val route: Route get() = stacks.getValue(tab).lastOrNull() ?: Route.Root

    /** The top overlay, or null. */
    val overlay: Overlay? get() = overlays.lastOrNull()

    /** Whether [back] would do anything. */
    val canGoBack: Boolean get() = overlays.isNotEmpty() || stacks.getValue(tab).isNotEmpty() || tab != Tab.Today

    /** Switches tab. Re-selecting the current tab returns it to its root. Overlays close. */
    fun select(t: Tab) {
        overlays.clear()
        if (t == tab) stacks.getValue(t).clear()
        tab = t
        save()
    }

    fun push(r: Route) {
        if (r == Route.Root) return
        stacks.getValue(tab).add(r)
        save()
    }

    /** Replaces the top route (e.g. switching the admin section) without growing the stack. */
    fun replace(r: Route) {
        val s = stacks.getValue(tab)
        if (s.isNotEmpty()) s.removeAt(s.lastIndex)
        push(r)
        save()
    }

    fun open(o: Overlay) {
        overlays.add(o)
        save()
    }

    /** Closes the top overlay. */
    fun close() {
        if (overlays.isNotEmpty()) overlays.removeAt(overlays.lastIndex)
        save()
    }

    /** Closes [o] wherever it is in the overlay stack. */
    fun close(o: Overlay) {
        overlays.remove(o)
        save()
    }

    /** Back to a fresh start: Today, nothing pushed, nothing open, nothing kept. */
    fun reset() {
        overlays.clear()
        stacks.values.forEach { it.clear() }
        kept.clear()
        tab = Tab.Today
        save()
    }

    /** One step back; false when there is nowhere to go (the system handles Back). */
    fun back(): Boolean = backStep().also { if (it) save() }

    private fun backStep(): Boolean {
        if (overlays.isNotEmpty()) {
            overlays.removeAt(overlays.lastIndex)
            return true
        }
        val s = stacks.getValue(tab)
        if (s.isNotEmpty()) {
            s.removeAt(s.lastIndex)
            return true
        }
        if (tab != Tab.Today) {
            tab = Tab.Today
            return true
        }
        return false
    }

    companion object {
        /** A [NavState] from [encoded] (see [encode]); a fresh one when it is null or unreadable. */
        fun restore(encoded: String?, onSave: (String) -> Unit = {}): NavState {
            val saved = encoded?.let { runCatching { ApiJson.decodeFromString(SavedNav.serializer(), it) }.getOrNull() }
                ?: return NavState(onSave = onSave)
            val nav = NavState(Tab.entries.firstOrNull { it.name == saved.tab } ?: Tab.Today, onSave)
            for ((t, routes) in saved.routes) {
                val tab = Tab.entries.firstOrNull { it.name == t } ?: continue
                nav.stacks.getValue(tab).addAll(routes.mapNotNull(::decodeRoute))
            }
            saved.addFood.forEach { nav.overlays.add(AddFoodOverlay(it)) }
            nav.kept.putAll(saved.kept)
            return nav
        }

        private fun encodeRoute(r: Route): String? = when (r) {
            Route.Root -> null
            is Route.Admin -> "admin:${r.section.name}"
            is Route.Auth -> "auth:${r.screen.name}"
        }

        private fun decodeRoute(s: String): Route? {
            val (kind, arg) = s.split(':', limit = 2).takeIf { it.size == 2 } ?: return null
            return when (kind) {
                "admin" -> AdminSection.entries.firstOrNull { it.name == arg }?.let { Route.Admin(it) }
                "auth" -> AuthScreen.entries.firstOrNull { it.name == arg }?.let { Route.Auth(it) }
                else -> null
            }
        }
    }
}

/** [NavState] as saved: names only, so an app update that renames something restores what it still knows. */
@Serializable
private data class SavedNav(
    val tab: String,
    val routes: Map<String, List<String>> = emptyMap(),
    val addFood: List<String> = emptyList(),
    val kept: Map<String, String> = emptyMap(),
)

/**
 * Keeps the [NavState] across activity recreation: a language change, a
 * system dark-mode flip under theme System, font scale, a multi-window resize.
 * The tab, pushed routes and open overlays (with a step-up's pending retry,
 * whose callbacks reach only ViewModels) survive. Process death: the state is
 * mirrored into [saved] on every change and restored from it (see [NavState]).
 */
class NavHolder(saved: SavedStateHandle) : ViewModel() {
    val nav = NavState.restore(saved.get<String>(KEY)) { saved[KEY] = it }

    private companion object {
        const val KEY = "nav"
    }
}

/** The activity-scoped [NavState]; see [NavHolder]. */
@Composable
fun rememberNavState(): NavState = viewModel(key = "nav") { NavHolder(createSavedStateHandle()) }.nav

/**
 * While signed out, [nav] goes back to a fresh start, so the next sign-in (maybe
 * another account) opens on Today, as the web's login lands on the dashboard,
 * not on the tab, pushed page or sheet the last session left open.
 */
@Composable
fun ResetNavWhileSignedOut(signedOut: Boolean, nav: NavState) {
    if (signedOut) LaunchedEffect(Unit) { nav.reset() }
}
