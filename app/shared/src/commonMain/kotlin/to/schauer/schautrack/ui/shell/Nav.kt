package to.schauer.schautrack.ui.shell

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshots.SnapshotStateList
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewmodel.compose.viewModel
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
 */
class NavState(initial: Tab = Tab.Today) {
    var tab by mutableStateOf(initial)
        private set

    private val stacks: Map<Tab, SnapshotStateList<Route>> = Tab.entries.associateWith { mutableStateListOf() }
    private val overlays = mutableStateListOf<Overlay>()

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
    }

    fun push(r: Route) {
        if (r == Route.Root) return
        stacks.getValue(tab).add(r)
    }

    /** Replaces the top route (e.g. switching the admin section) without growing the stack. */
    fun replace(r: Route) {
        val s = stacks.getValue(tab)
        if (s.isNotEmpty()) s.removeAt(s.lastIndex)
        push(r)
    }

    fun open(o: Overlay) {
        overlays.add(o)
    }

    /** Closes the top overlay. */
    fun close() {
        if (overlays.isNotEmpty()) overlays.removeAt(overlays.lastIndex)
    }

    /** Closes [o] wherever it is in the overlay stack. */
    fun close(o: Overlay) {
        overlays.remove(o)
    }

    /** Back to a fresh start: Today, nothing pushed, nothing open. */
    fun reset() {
        overlays.clear()
        stacks.values.forEach { it.clear() }
        tab = Tab.Today
    }

    /** One step back; false when there is nowhere to go (the system handles Back). */
    fun back(): Boolean {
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
}

/**
 * Keeps the [NavState] across activity recreation: a language change, a
 * system dark-mode flip under theme System, font scale, a multi-window resize.
 * The tab, pushed routes and open overlays (with a step-up's pending retry,
 * whose callbacks reach only ViewModels) survive; process death does not.
 */
class NavHolder : ViewModel() {
    val nav = NavState()
}

/** The activity-scoped [NavState]; see [NavHolder]. */
@Composable
fun rememberNavState(): NavState = viewModel(key = "nav") { NavHolder() }.nav

/**
 * While signed out, [nav] goes back to a fresh start, so the next sign-in (maybe
 * another account) opens on Today, as the web's login lands on the dashboard,
 * not on the tab, pushed page or sheet the last session left open.
 */
@Composable
fun ResetNavWhileSignedOut(signedOut: Boolean, nav: NavState) {
    if (signedOut) LaunchedEffect(Unit) { nav.reset() }
}
