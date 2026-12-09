package to.schauer.schautrack.ui.auth

import android.os.Looper
import android.view.View
import android.view.ViewGroup
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import to.schauer.schautrack.AppConfig
import to.schauer.schautrack.data.Session
import to.schauer.schautrack.data.model.AuthInfo
import to.schauer.schautrack.data.model.OidcProvider
import to.schauer.schautrack.data.model.RegistrationInfo
import to.schauer.schautrack.fakes.FakeAuthApi
import to.schauer.schautrack.platform.AndroidPlatform
import to.schauer.schautrack.platform.LocalPlatform
import to.schauer.schautrack.ui.shell.AuthScreen
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.time.Duration

/**
 * Lane A release polish, rendered: the signed-out screens carry the app's own
 * header (no web "Login" / "Register" nav), Register ends in "Already have an
 * account? Sign in" with only "Sign in" as the link, Reset password says where
 * the code went and offers a new one, and iOS shows no Google / OIDC button.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class AuthScreensRenderTest {
    private val platformName = AppConfig.platformName

    @Before fun setUp() = Dispatchers.setMain(UnconfinedTestDispatcher())

    @After fun tearDown() {
        AppConfig.platformName = platformName
        Dispatchers.resetMain()
    }

    private fun settle() = repeat(20) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }

    private fun auth() = FakeAuthApi().apply {
        authInfo = AuthInfo(passkeysEnabled = false, oidc = OidcProvider(label = "Google", slug = "google"))
        registrationInfo = RegistrationInfo(registrationEnabled = true, inviteRequired = false, legalEnabled = false)
    }

    private fun flow(auth: FakeAuthApi, start: AuthScreen) = AuthFlowViewModel(
        auth = auth, server = "https://track.example.org", start = start, timezone = "Europe/Berlin", invite = null,
        prefillEmail = "", finish = { Session("https://track.example.org", "stk_x", 9, "a@example.org", null) },
    )

    /** Renders [vm]'s screen; returns tag -> the text under it (merged), for every tagged node. */
    private fun render(vm: AuthFlowViewModel): Map<String, String> {
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        activity.setContent {
            SchautrackTheme {
                CompositionLocalProvider(LocalPlatform provides AndroidPlatform(activity)) {
                    AuthFlowContent(vm, onToLogin = {}, onSignedIn = {})
                }
            }
        }
        settle()
        val root = findRoot(activity.window.decorView) ?: error("no compose root")
        val out = mutableMapOf<String, String>()
        fun text(n: SemanticsNode): String =
            (n.config.getOrNull(SemanticsProperties.Text).orEmpty().joinToString("") { it.text } + n.children.joinToString("") { text(it) })
        fun walk(n: SemanticsNode) {
            n.config.getOrNull(SemanticsProperties.TestTag)?.let { out[it] = text(n) }
            n.children.forEach(::walk)
        }
        walk(root.semanticsOwner.unmergedRootSemanticsNode)
        return out
    }

    private fun findRoot(v: View): ViewRootForTest? {
        if (v is ViewRootForTest) return v
        if (v is ViewGroup) for (i in 0 until v.childCount) findRoot(v.getChildAt(i))?.let { return it }
        return null
    }

    @Test
    fun `signed-out screens have the app header, not the web nav`() {
        val t = render(flow(auth(), AuthScreen.Register))
        assertTrue(t.keys.toString(), "auth-app-header" in t)
        assertEquals("Schautrack", t["auth-app-header"])
        assertFalse(t.keys.toString(), "header-login" in t || "header-register" in t)
    }

    @Test
    fun `register asks the question and links only Sign in`() {
        val t = render(flow(auth(), AuthScreen.Register))
        assertEquals("Sign in", t["register-to-login"])
    }

    @Test
    fun `register offers Google on Android and hides it on iOS`() {
        AppConfig.platformName = "Android"
        assertTrue(render(flow(auth(), AuthScreen.Register)).containsKey("register-sso"))
        AppConfig.platformName = "iOS"
        assertFalse(render(flow(auth(), AuthScreen.Register)).containsKey("register-sso"))
    }

    @Test
    fun `reset password says where the code went and offers a new one`() {
        val vm = flow(auth(), AuthScreen.ForgotPassword)
        vm.editForgot { it.copy(email = "ana@example.org", captcha = "2") }
        vm.submitForgot()
        assertEquals(AuthScreen.ResetPassword, vm.state.value.screen)
        val t = render(vm)
        assertTrue(t.toString(), t.values.any { "We sent a code to ana@example.org." in it })
        assertEquals("Send a new code", t["reset-new-code"])
    }
}
