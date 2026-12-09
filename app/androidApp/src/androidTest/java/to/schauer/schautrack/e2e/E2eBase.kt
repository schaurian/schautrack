package to.schauer.schautrack.e2e

import android.content.Context
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import org.junit.After
import org.junit.Before
import org.junit.Rule
import to.schauer.schautrack.MainActivity
import to.schauer.schautrack.data.PrefsSessionStore
import java.net.HttpURLConnection
import java.net.URL

/**
 * Shared plumbing for the lanes' e2e flows (one `@Test` class per lane).
 *
 * Instrumentation arguments: `server` (default http://localhost:3000, reached
 * through `adb reverse tcp:3000 tcp:3000`), `email`, `password`.
 * Each test starts signed out with the default theme; [launch] opens the app,
 * [login] signs in through the UI, [setTheme] switches the per-device theme
 * and recreates the activity, [shot] writes `{light|dark}-<name>.png` to
 * `/sdcard/Download/parity/`.
 */
@OptIn(ExperimentalTestApi::class)
abstract class E2eBase {
    enum class Mode { Light, Dark }

    @get:Rule val compose = createEmptyComposeRule()

    protected val args = InstrumentationRegistry.getArguments()
    protected val server: String = args.getString("server") ?: "http://localhost:3000"
    protected val email: String = args.getString("email").orEmpty()
    protected val password: String = args.getString("password").orEmpty()
    protected val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    protected val device: UiDevice = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())

    protected lateinit var scenario: ActivityScenario<MainActivity>
    protected var mode: Mode = Mode.Light
        private set

    private fun prefs() = context.getSharedPreferences(PrefsSessionStore.PREFS_NAME, Context.MODE_PRIVATE)

    @Before
    fun resetDevice() {
        prefs().edit().clear().commit()
        writeTheme(Mode.Light)
    }

    @After
    fun closeApp() {
        if (!::scenario.isInitialized) return
        // After a round trip through another app (SsoFlow's Custom Tab), the redirect can land in a
        // new MainActivity and ActivityScenario loses the one it launched: close() then throws
        // "Current state was null". The test body has passed by then; only that case is tolerated.
        try {
            scenario.close()
        } catch (e: NullPointerException) {
            if (e.message?.contains("Current state was null") != true) throw e
        }
    }

    fun launch() {
        scenario = ActivityScenario.launch(MainActivity::class.java)
    }

    /** Waits up to [timeoutMs] for a node tagged [tag]. */
    fun waitForTag(tag: String, timeoutMs: Long = 30_000) {
        compose.waitUntil(timeoutMs) { compose.onAllNodes(androidx.compose.ui.test.hasTestTag(tag)).fetchSemanticsNodes().isNotEmpty() }
    }

    /** Signs in through the login screen as [email] on [server] and waits for the shell. */
    fun login(user: String = email, pass: String = password) {
        require(user.isNotEmpty() && pass.isNotEmpty()) { "pass -e email and -e password as instrumentation arguments" }
        waitForTag("login-server")
        compose.onNodeWithTag("login-server").performTextReplacement(server)
        compose.onNodeWithTag("login-email").performTextReplacement(user)
        compose.onNodeWithTag("login-password").performTextReplacement(pass)
        // Through the semantics action, not a touch: the keyboard can still cover the button here,
        // and a touch under it never reaches the app (SharingFlow sat on the filled form).
        compose.onNodeWithTag("login-submit").performSemanticsAction(SemanticsActions.OnClick)
        waitForTag("app-shell", 60_000)
    }

    /** Signs out through Account (revokes the token, so reruns do not hit the per-user token cap). */
    fun logout() {
        compose.onNodeWithTag("tab-account").performClick()
        waitForTag("sign-out")
        // Log out sits at the end of the Account page, below the fold on a phone.
        compose.onNodeWithTag("sign-out").performScrollTo().performClick()
        waitForTag("login-server", 30_000)
    }

    private fun writeTheme(m: Mode) {
        prefs().edit().putString(PrefsSessionStore.KEY_THEME, m.name.lowercase()).commit()
        mode = m
    }

    /** Switches the per-device theme the way Preferences does and recreates the activity. */
    fun setTheme(m: Mode) {
        writeTheme(m)
        if (::scenario.isInitialized) scenario.recreate()
        compose.waitForIdle()
    }

    /** Theme "System" (follows the device's night mode), then recreates the activity. */
    fun setSystemTheme() {
        prefs().edit().putString(PrefsSessionStore.KEY_THEME, "system").commit()
        if (::scenario.isInitialized) scenario.recreate()
        compose.waitForIdle()
    }

    /** The device's night mode, as `cmd uimode night yes|no` sets it (the activity recreates). */
    fun systemNight(on: Boolean) {
        device.executeShellCommand("cmd uimode night ${if (on) "yes" else "no"}")
        compose.waitForIdle()
    }

    /** Whether the screen's left edge, halfway down (page background), is dark. */
    fun backgroundIsDark(): Boolean {
        val shot = InstrumentationRegistry.getInstrumentation().uiAutomation.takeScreenshot() ?: error("no screenshot")
        val px = shot.getPixel(4, shot.height / 2)
        val luma = (0.299 * ((px shr 16) and 0xFF) + 0.587 * ((px shr 8) and 0xFF) + 0.114 * (px and 0xFF))
        return luma < 80
    }

    /**
     * POSTs [json] to `/api/v1/[path]` with the signed-in app's own token, as
     * another client (the web) would write: a change the app has to learn
     * about through live updates. Returns the HTTP status.
     */
    fun apiPost(path: String, json: String): Int {
        val session = PrefsSessionStore(context).load() ?: error("not signed in")
        val c = URL(session.serverUrl.trimEnd('/') + "/api/v1/" + path).openConnection() as HttpURLConnection
        try {
            c.requestMethod = "POST"
            c.doOutput = true
            c.setRequestProperty("Authorization", "Bearer ${session.token}")
            c.setRequestProperty("Content-Type", "application/json")
            c.outputStream.use { it.write(json.toByteArray()) }
            return c.responseCode
        } finally {
            c.disconnect()
        }
    }

    /** Writes a screenshot of the device to /sdcard/Download/parity/{light|dark}-[name].png. */
    fun shot(name: String) {
        compose.waitForIdle()
        Thread.sleep(500) // let ripples and the keyboard settle
        device.executeShellCommand("mkdir -p $SHOTS")
        device.executeShellCommand("screencap -p $SHOTS/${mode.name.lowercase()}-$name.png")
    }

    companion object {
        const val SHOTS = "/sdcard/Download/parity"
    }
}
