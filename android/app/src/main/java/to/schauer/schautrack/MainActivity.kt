package to.schauer.schautrack

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.security.NetworkSecurityPolicy
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.DateRange
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import to.schauer.schautrack.data.ApiClient
import to.schauer.schautrack.data.AuthClient
import to.schauer.schautrack.data.Http
import to.schauer.schautrack.data.Link
import to.schauer.schautrack.data.PrefsSessionStore
import to.schauer.schautrack.data.Session
import to.schauer.schautrack.data.SessionStore
import to.schauer.schautrack.ui.common.ErrorText
import to.schauer.schautrack.ui.day.DayScreen
import to.schauer.schautrack.ui.day.DayViewModel
import to.schauer.schautrack.ui.friends.FriendDetailScreen
import to.schauer.schautrack.ui.friends.FriendsScreen
import to.schauer.schautrack.ui.login.LoginScreen
import to.schauer.schautrack.ui.login.LoginViewModel
import to.schauer.schautrack.ui.settings.HomeViewModel
import to.schauer.schautrack.ui.settings.SettingsScreen
import to.schauer.schautrack.ui.theme.SchautrackTheme
import to.schauer.schautrack.ui.weight.WeightScreen
import to.schauer.schautrack.ui.weight.WeightViewModel
import java.time.LocalDate

/**
 * The launcher activity (name kept from the WebView build so pinned home-screen
 * shortcuts survive the upgrade). Hosts the native Compose app; the web app is
 * still reachable through [WebAppActivity] for what the native screens do not cover.
 */
class MainActivity : ComponentActivity() {

    private val store: SessionStore by lazy { PrefsSessionStore(this) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            SchautrackTheme {
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    AppRoot(store, ::openWeb)
                }
            }
        }
    }

    private fun openWeb(server: String?) {
        UrlPolicy.normalizeServerUrlInput(server.orEmpty())?.let { url ->
            if (!url.startsWith("http://") || cleartextAllowed(url)) store.serverUrl = url
        }
        startActivity(Intent(this, WebAppActivity::class.java))
    }
}

/** Whether the platform's network security config lets the app talk plain HTTP to [url]'s host. */
fun cleartextAllowed(url: String): Boolean {
    val host = url.toUri().host ?: return false
    return NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted(host)
}

private fun tokenName(): String = "Android app (${Build.MANUFACTURER} ${Build.MODEL})".take(60)

@Composable
private fun AppRoot(store: SessionStore, openWeb: (String?) -> Unit) {
    var session by remember { mutableStateOf(store.load()) }
    var notice by rememberSaveable { mutableStateOf<String?>(null) }
    var loginGeneration by rememberSaveable { mutableStateOf(0) }

    val current = session
    if (current == null) {
        val vm: LoginViewModel = viewModel(key = "login-$loginGeneration") {
            LoginViewModel(
                store = store,
                authFactory = { base -> AuthClient(base, Http.client) },
                apiFactory = { base, token -> ApiClient(base, token, Http.client) },
                normalizeUrl = UrlPolicy::normalizeServerUrlInput,
                cleartextAllowed = ::cleartextAllowed,
                tokenName = tokenName(),
            )
        }
        val s by vm.state.collectAsStateWithLifecycle()
        LaunchedEffect(s.signedIn) {
            s.signedIn?.let {
                notice = null
                session = it
            }
        }
        LoginScreen(vm, notice, onOpenWeb = openWeb)
    } else {
        HomeScreen(current, store, openWeb, onSignedOut = { note ->
            notice = note
            loginGeneration++
            session = null
        })
    }
}

private enum class Tab(val label: String) { Today("Today"), Weight("Weight"), Friends("Friends"), Settings("Settings") }

@Composable
private fun HomeScreen(session: Session, store: SessionStore, openWeb: (String?) -> Unit, onSignedOut: (String?) -> Unit) {
    val api = remember(session.token) { ApiClient(session.serverUrl, session.token, Http.client) }
    val home: HomeViewModel = viewModel(key = "home-${session.token.takeLast(8)}") {
        HomeViewModel(
            api = api,
            revoke = {
                val cookie = session.sessionCookie
                cookie != null && AuthClient.revokeAndLogout(session.serverUrl, Http.client, cookie, session.tokenId)
            },
            clearLocal = store::clear,
        )
    }
    val hs by home.state.collectAsStateWithLifecycle()
    LaunchedEffect(hs.signedOut) { if (hs.signedOut) onSignedOut(hs.signOutNote) }

    val me = hs.me
    if (me == null) {
        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            if (hs.loading) CircularProgressIndicator()
            else Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.padding(24.dp)) {
                ErrorText(hs.error ?: "Could not load your account.")
                Button(onClick = home::loadMe, modifier = Modifier.padding(top = 12.dp)) { Text("Retry") }
                TextButton(onClick = home::signOut) { Text("Sign out") }
                TextButton(onClick = { openWeb(session.serverUrl) }) { Text("Open web version") }
            }
        }
        return
    }

    var tab by rememberSaveable { mutableStateOf(Tab.Today) }
    var friend by remember { mutableStateOf<Link?>(null) }
    BackHandler(enabled = friend != null) { friend = null }
    BackHandler(enabled = friend == null && tab != Tab.Today) { tab = Tab.Today }

    val dayVm: DayViewModel = viewModel(key = "day-${session.token.takeLast(8)}") { DayViewModel(api, me, onUnauthorized = home::expired) }
    LaunchedEffect(me.user.dailyGoal) { dayVm.setGoal(me.user.dailyGoal) }

    Scaffold(
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                for (t in Tab.entries) {
                    NavigationBarItem(
                        selected = tab == t,
                        onClick = { friend = null; tab = t },
                        icon = {
                            Icon(
                                when (t) {
                                    Tab.Today -> Icons.Default.DateRange
                                    Tab.Weight -> Icons.AutoMirrored.Filled.List
                                    Tab.Friends -> Icons.Default.Person
                                    Tab.Settings -> Icons.Default.Settings
                                },
                                contentDescription = null,
                            )
                        },
                        label = { Text(t.label) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = MaterialTheme.colorScheme.onPrimary,
                            indicatorColor = MaterialTheme.colorScheme.primary,
                            selectedTextColor = MaterialTheme.colorScheme.onSurface,
                            unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        ),
                        modifier = Modifier.testTag("tab-${t.name.lowercase()}"),
                    )
                }
            }
        },
    ) { inner ->
        Box(Modifier.padding(inner)) {
            val f = friend
            when {
                f != null -> FriendDetailScreen(api, me, f, onBack = { friend = null })
                tab == Tab.Today -> DayScreen(dayVm)
                tab == Tab.Weight -> {
                    val wVm: WeightViewModel = viewModel(key = "weight-${session.token.takeLast(8)}") {
                        WeightViewModel(api, me.user.weightUnit, LocalDate.parse(me.server.today), onUnauthorized = home::expired)
                    }
                    WeightScreen(wVm)
                }
                tab == Tab.Friends -> FriendsScreen(home, onOpen = { friend = it })
                tab == Tab.Settings -> SettingsScreen(home, session.serverUrl, onOpenWeb = { openWeb(session.serverUrl) })
            }
        }
    }
}
