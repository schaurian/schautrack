package to.schauer.schautrack

import androidx.compose.runtime.CompositionLocalProvider
import to.schauer.schautrack.platform.AndroidPlatform
import to.schauer.schautrack.platform.LocalPlatform
import to.schauer.schautrack.ui.shell.offer
import android.content.Context
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat
import to.schauer.schautrack.data.PrefsSessionStore
import to.schauer.schautrack.data.SessionStore
import to.schauer.schautrack.ui.shell.AppLanguage
import to.schauer.schautrack.ui.shell.AppRoot
import to.schauer.schautrack.ui.shell.AppTheme
import to.schauer.schautrack.ui.shell.InviteLinkBus
import to.schauer.schautrack.ui.shell.OidcRedirectBus
import to.schauer.schautrack.ui.shell.ThemeController
import to.schauer.schautrack.ui.shell.TourController
import to.schauer.schautrack.ui.theme.isDark

/**
 * The launcher activity (name kept from the WebView build so pinned home-screen
 * shortcuts survive the upgrade). Hosts the native Compose app in the
 * per-device theme; receives the OIDC handoff redirect and `/register?invite=`
 * links (singleTop, so they arrive in [onNewIntent] while running). There is no
 * WebView: anything web-only (an old server's UI, documents) opens in a Custom Tab.
 */
class MainActivity : ComponentActivity() {

    private val store: SessionStore by lazy { PrefsSessionStore(this) }
    private val theme by lazy { ThemeController(store) }
    private val tour = TourController()
    private val oidc by lazy { OidcRedirectBus(packageName) }
    private val invites = InviteLinkBus()
    private val platform by lazy { AndroidPlatform(this) }

    /** Below API 33 the app language is this context's locale (AppLanguage); 33+ leaves it to the framework. */
    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(AppLanguage.wrap(newBase, PrefsSessionStore(newBase).appLanguage))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AppConfig.defaultServer = BuildConfig.DEFAULT_SERVER
        AppConfig.versionName = BuildConfig.VERSION_NAME
        AppConfig.isDebug = BuildConfig.DEBUG
        AppConfig.applicationId = BuildConfig.APPLICATION_ID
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
            AppTheme(theme) {
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    CompositionLocalProvider(LocalPlatform provides platform) {
                        AppRoot(store, theme, tour, oidc, invites)
                    }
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
}
