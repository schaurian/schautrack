package to.schauer.schautrack.ui.shell

import to.schauer.schautrack.platform.Strings
import to.schauer.schautrack.resources.*
import androidx.compose.ui.backhandler.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Scaffold
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.platform.testTag
import kotlinx.coroutines.flow.SharedFlow
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.http.StepUpRequired
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.ui.account.AccountScreen
import to.schauer.schautrack.ui.account.StepUpSheet
import to.schauer.schautrack.ui.addfood.AddFoodSheet
import to.schauer.schautrack.ui.admin.AdminScreen
import to.schauer.schautrack.ui.auth.AuthScreens
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.StToastHost
import to.schauer.schautrack.ui.design.StToastState
import to.schauer.schautrack.ui.plan.PlanScreen
import to.schauer.schautrack.ui.settings.SettingsScreen
import to.schauer.schautrack.ui.today.TodayScreen
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StSize

/** Shell services the tabs need besides `apis`, `me` and `nav`. */
class ShellServices(
    val theme: ThemeController,
    val tour: TourController,
    val oidc: OidcRedirectBus,
    val serverUrl: String,
    val openInBrowser: (String) -> Unit,
)

/**
 * The signed-in app: the current tab's page (or a pushed route), the bottom
 * nav, the toast host and the shell-level overlays (Add food, step-up).
 * System Back goes through [NavState.back].
 */
@Composable
fun AppShell(
    apis: Apis,
    me: Me,
    nav: NavState,
    events: SharedFlow<ServerEvent>,
    onSessionExpired: () -> Unit,
    services: ShellServices,
    pendingIncoming: Int,
    signingOut: Boolean,
    onSignOut: () -> Unit,
    onMeChanged: (Me) -> Unit,
    onAccountDeleted: () -> Unit = onSessionExpired,
    /** Emails of link requests that arrive while open (PendingLinks.arrivals): toasted as the web does. */
    linkArrivals: kotlinx.coroutines.flow.Flow<String> = kotlinx.coroutines.flow.emptyFlow(),
) {
    val toasts = remember { StToastState() }
    val locale = to.schauer.schautrack.platform.currentLocaleTag()
    LaunchedEffect(linkArrivals, locale) {
        linkArrivals.collect { toasts.show(Strings.getString(Res.string.common__notifications_linkrequestwantstolink, it)) }
    }
    val onStepUp: (StepUpRequired, () -> Unit) -> Unit = { required, retry ->
        nav.open(StepUpOverlay(required) { ok -> if (ok) retry() })
    }
    BackHandler(enabled = nav.canGoBack) { nav.back() }
    CompositionLocalProvider(LocalStToastState provides toasts) {
        Scaffold(
            containerColor = LocalStColors.current.background,
            contentWindowInsets = WindowInsets(0),
            bottomBar = { BottomNav(nav.tab, pendingIncoming, onSelect = nav::select) },
        ) { inner ->
            Box(Modifier.padding(inner).fillMaxSize().testTag("app-shell")) {
                when (val r = nav.route) {
                    Route.Root -> when (nav.tab) {
                        Tab.Today -> TodayScreen(apis, me, nav, events, services.tour, onMeChanged, onSessionExpired)
                        Tab.Plan -> PlanScreen(apis, me, nav, events, onMeChanged, onSessionExpired)
                        Tab.Settings -> SettingsScreen(
                            apis, me, nav, events, services.theme, services.tour, pendingIncoming, services.serverUrl,
                            onMeChanged, onStepUp, onSessionExpired, services.openInBrowser,
                        )
                        Tab.Account -> AccountScreen(
                            apis, me, nav, services.serverUrl, services.oidc, signingOut, onSignOut, onStepUp,
                            onSessionExpired, services.openInBrowser, onAccountDeleted,
                        )
                    }
                    is Route.Admin -> AdminScreen(apis, me, nav, r.section, services.serverUrl, onSessionExpired)
                    is Route.Auth -> AuthScreens(
                        r.screen, services.serverUrl, invite = null, oidc = services.oidc,
                        onNavigate = { s -> if (s == null) nav.back() else nav.replace(Route.Auth(s)) },
                        onBack = { nav.back() }, onSignedIn = { nav.back() },
                    )
                }
                // Clear of the Today FAB, as the web's Toaster offset is (App.tsx): an Undo toast never lands on it.
                StToastHost(toasts, Modifier.align(Alignment.BottomCenter).padding(bottom = StSize.fab + 16.dp))
            }
        }
        when (val o = nav.overlay) {
            is AddFoodOverlay -> AddFoodSheet(apis, me, nav, o.date, onDismiss = { nav.close(o) }, onSaved = {}, onSessionExpired = onSessionExpired)
            is StepUpOverlay -> StepUpSheet(apis, me, nav, o.required, services.oidc) { ok ->
                nav.close(o)
                o.onDone(ok)
            }
            else -> Unit // other overlays are rendered by the page that opened them
        }
    }
}
