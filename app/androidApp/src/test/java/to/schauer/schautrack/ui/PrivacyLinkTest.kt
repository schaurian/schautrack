package to.schauer.schautrack.ui

import android.os.Looper
import android.view.View
import android.view.ViewGroup
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.snapshots.Snapshot
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import to.schauer.schautrack.fakes.FakeApis
import to.schauer.schautrack.fakes.FakeAuthApi
import to.schauer.schautrack.fakes.FakeMeApi
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.platform.AndroidPlatform
import to.schauer.schautrack.platform.LocalPlatform
import to.schauer.schautrack.platform.Platform
import to.schauer.schautrack.ui.login.LoginScreen
import to.schauer.schautrack.ui.login.LoginViewModel
import to.schauer.schautrack.ui.settings.sections.HelpSection
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.shell.TourController
import to.schauer.schautrack.ui.theme.SchautrackTheme
import java.time.Duration

/**
 * Google Play's User Data policy and App Store 5.1.1(i) want the privacy policy
 * reachable inside the app: before sign-in (the login screen) and after it
 * (Settings → Help & about). Both open the project's policy page itself, on any
 * server: never the server address, never a path on it.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class PrivacyLinkTest {
    private val opened = mutableListOf<String>()

    @Before fun setUp() = Dispatchers.setMain(UnconfinedTestDispatcher())
    @After fun tearDown() = Dispatchers.resetMain()

    private fun settle() = repeat(20) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }

    /** Renders [content] with a platform that records what it opens; clicks the node tagged [tag]; returns its text. */
    private fun clickTag(tag: String, content: @Composable () -> Unit): String {
        val controller = Robolectric.buildActivity(ComponentActivity::class.java).setup()
        val activity = controller.get()
        val real = AndroidPlatform(activity)
        val recording = object : Platform by real {
            override fun openInBrowser(url: String) { opened += url }
        }
        activity.setContent {
            SchautrackTheme { CompositionLocalProvider(LocalPlatform provides recording) { content() } }
        }
        settle()
        val root = findRoot(activity.window.decorView) ?: error("no compose root")
        fun text(n: SemanticsNode): String =
            n.config.getOrNull(SemanticsProperties.Text).orEmpty().joinToString("") { it.text } + n.children.joinToString("") { text(it) }
        fun find(n: SemanticsNode): SemanticsNode? =
            if (n.config.getOrNull(SemanticsProperties.TestTag) == tag) n else n.children.firstNotNullOfOrNull(::find)
        val node = find(root.semanticsOwner.unmergedRootSemanticsNode) ?: error("no node tagged $tag")
        val label = text(node)
        // The click action sits on the tagged node or on one inside it (StButton's own clickable).
        fun onClick(n: SemanticsNode): androidx.compose.ui.semantics.AccessibilityAction<() -> Boolean>? =
            n.config.getOrNull(SemanticsActions.OnClick) ?: n.children.firstNotNullOfOrNull(::onClick)
        val click = onClick(node) ?: error("$tag is not clickable")
        activity.runOnUiThread { click.action?.invoke() }
        settle()
        // Leave nothing composing for the next Robolectric test in this JVM (the global
        // snapshot apply notifier is shared): flush, then tear the activity down.
        Snapshot.sendApplyNotifications()
        settle()
        controller.pause().stop().destroy()
        settle()
        return label
    }

    private fun findRoot(v: View): ViewRootForTest? {
        if (v is ViewRootForTest) return v
        if (v is ViewGroup) for (i in 0 until v.childCount) findRoot(v.getChildAt(i))?.let { return it }
        return null
    }

    @Test
    fun `the login screen links the privacy policy, whatever server is typed`() {
        val vm = LoginViewModel(
            store = FakeStore(serverUrl = "https://track.example.org"),
            authFactory = { FakeAuthApi(it) },
            apiFactory = { _, _ -> FakeMeApi() },
            normalizeUrl = { it.trim().ifEmpty { null } },
            cleartextAllowed = { false },
            tokenName = "Android app (test)",
        )
        val label = clickTag("login-privacy") { LoginScreen(vm, notice = null, onOpenInBrowser = { opened += "server:$it" }) }
        assertEquals("Privacy policy", label)
        assertEquals(listOf("https://schautrack.com/privacy"), opened)
    }

    @Test
    fun `Help and about links the same privacy policy, not the server`() {
        val label = clickTag("about-privacy") {
            HelpSection(FakeApis().apis, fakeMe(), NavState(), TourController(), "https://track.example.org", openInBrowser = { opened += it })
        }
        assertEquals("Privacy policy", label)
        assertEquals(listOf("https://schautrack.com/privacy"), opened)
    }
}
