package to.schauer.schautrack

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.security.NetworkSecurityPolicy
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalView
import androidx.core.net.toUri
import androidx.core.view.WindowCompat
import to.schauer.schautrack.data.PrefsSessionStore
import to.schauer.schautrack.data.SessionStore
import to.schauer.schautrack.ui.shell.AppRoot
import to.schauer.schautrack.ui.shell.InviteLinkBus
import to.schauer.schautrack.ui.shell.OidcRedirectBus
import to.schauer.schautrack.ui.shell.ThemeController
import to.schauer.schautrack.ui.shell.TourController
import to.schauer.schautrack.ui.theme.SchautrackTheme
import to.schauer.schautrack.ui.theme.isDark

/**
 * The launcher activity (name kept from the WebView build so pinned home-screen
 * shortcuts survive the upgrade). Hosts the native Compose app in the
 * per-device theme; receives the OIDC handoff redirect and `/register?invite=`
 * links (singleTop, so they arrive in [onNewIntent] while running). The web app
 * is still reachable through [WebAppActivity] from the login screen until F.
 */
class MainActivity : ComponentActivity() {

    private val store: SessionStore by lazy { PrefsSessionStore(this) }
    private val theme by lazy { ThemeController(store) }
    private val tour = TourController()
    private val oidc by lazy { OidcRedirectBus(packageName) }
    private val invites = InviteLinkBus()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (savedInstanceState == null) handleLink(intent)
        setContent {
            val dark = theme.pref.isDark()
            val view = LocalView.current
            SideEffect {
                // Status and navigation bar icons follow the resolved theme, not the system's.
                WindowCompat.getInsetsController(window, view).apply {
                    isAppearanceLightStatusBars = !dark
                    isAppearanceLightNavigationBars = !dark
                }
            }
            SchautrackTheme(pref = theme.pref, darkBase = theme.darkBase) {
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    AppRoot(store, theme, tour, oidc, invites, ::openWeb)
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleLink(intent)
    }

    private fun handleLink(intent: Intent?) {
        if (intent?.action != Intent.ACTION_VIEW) return
        val uri = intent.data ?: return
        if (!oidc.offer(uri)) invites.offer(uri)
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

/** The name the app's token gets on the server (Account → API tokens). */
fun tokenName(): String = "Android app (${Build.MANUFACTURER} ${Build.MODEL})".take(60)
