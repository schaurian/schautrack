@file:Suppress("FunctionNaming")

package to.schauer.schautrack.ui

import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.uikit.OnFocusBehavior
import androidx.compose.ui.window.ComposeUIViewController
import platform.Foundation.NSBundle
import platform.UIKit.UIUserInterfaceStyle
import platform.UIKit.UIViewController
import to.schauer.schautrack.AppConfig
import to.schauer.schautrack.platform.IosLinks
import to.schauer.schautrack.platform.dismissKeyboardOnBlankTap
import to.schauer.schautrack.platform.IosPlatform
import to.schauer.schautrack.platform.LocalPlatform
import to.schauer.schautrack.platform.PlatformHost
import to.schauer.schautrack.ui.shell.AppRoot
import to.schauer.schautrack.ui.shell.AppTheme
import to.schauer.schautrack.ui.shell.InviteLinkBus
import to.schauer.schautrack.ui.shell.OidcRedirectBus
import to.schauer.schautrack.ui.shell.ThemeController
import to.schauer.schautrack.ui.shell.TourController
import to.schauer.schautrack.ui.theme.isDark

/** Reads the build's settings from Info.plist (the xcconfig sets them per configuration). */
internal fun configure() {
    val info = NSBundle.mainBundle
    (info.objectForInfoDictionaryKey("SchautrackServer") as? String)?.takeIf { it.isNotBlank() }?.let { AppConfig.defaultServer = it }
    (info.objectForInfoDictionaryKey("CFBundleShortVersionString") as? String)?.let { AppConfig.versionName = it }
    AppConfig.isDebug = (info.objectForInfoDictionaryKey("SchautrackDebug") as? String) == "YES"
    info.bundleIdentifier?.let { AppConfig.applicationId = it }
    AppConfig.platformName = "iOS"
}

/**
 * The one symbol the Swift shell names (`MainViewControllerKt.MainViewController()`).
 * Everything inside is the shared Compose app the Android APK runs; links from
 * `onOpenURL` reach it through [IosLinks].
 */
fun MainViewController(): UIViewController {
    configure()
    val store = IosPlatform.sessionStore
    val theme = ThemeController(store)
    val tour = TourController()
    val oidc = OidcRedirectBus(AppConfig.applicationId)
    val invites = InviteLinkBus()
    lateinit var controller: UIViewController
    controller = ComposeUIViewController(configure = { onFocusBehavior = OnFocusBehavior.DoNothing }) {
        LaunchedEffect(Unit) { IosLinks.links.collect { link -> if (!oidc.offer(link)) invites.offer(link) } }
        val dark = theme.pref.isDark()
        SideEffect {
            // The status bar follows the resolved theme, not the system's.
            controller.overrideUserInterfaceStyle = if (dark) UIUserInterfaceStyle.UIUserInterfaceStyleDark else UIUserInterfaceStyle.UIUserInterfaceStyleLight
        }
        AppTheme(theme) {
            Surface(Modifier.fillMaxSize().dismissKeyboardOnBlankTap(), color = MaterialTheme.colorScheme.background) {
                CompositionLocalProvider(LocalPlatform provides IosPlatform) {
                    AppRoot(store, theme, tour, oidc, invites)
                }
            }
        }
    }
    PlatformHost.rootViewController = controller
    return controller
}
