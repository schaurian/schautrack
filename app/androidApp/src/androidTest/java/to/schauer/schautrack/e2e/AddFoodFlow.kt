package to.schauer.schautrack.e2e

import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import to.schauer.schautrack.data.Http
import to.schauer.schautrack.data.LoginStep
import to.schauer.schautrack.data.Session
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.api.createApis
import to.schauer.schautrack.data.api.createAuthApi
import to.schauer.schautrack.data.model.Entry
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.SavedFoodInput
import to.schauer.schautrack.data.model.SharesPatch
import to.schauer.schautrack.data.model.LinkPatch
import to.schauer.schautrack.ui.addfood.AddFoodSheet
import to.schauer.schautrack.ui.addfood.rememberSaveEntryAsFood
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StToastHost
import to.schauer.schautrack.ui.design.StToastState
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.SchautrackTheme
import to.schauer.schautrack.ui.theme.ThemePref
import kotlinx.datetime.LocalDate
import java.util.UUID

/**
 * L2's flow (plan: manual with an expression; Saved → Track; Photo; Scan;
 * save entry as food; the Settings section). Arguments: `email`/`password`
 * (the user) and `friendEmail`/`friendPassword` (an account that is linked in
 * setUp and shares its saved foods).
 *
 * Settings → Saved foods runs in the real app. The Add food sheet is hosted
 * in a bare activity with the same API wiring, because the Today FAB that
 * opens it belongs to L1 and is not on this branch yet.
 */
@RunWith(AndroidJUnit4::class)
class AddFoodFlow : E2eBase() {
    private val friendEmail = args.getString("friendEmail").orEmpty()
    private val friendPassword = args.getString("friendPassword").orEmpty()

    private class Signed(val apis: Apis, val tokenId: Long, val revoke: suspend () -> Unit)

    private suspend fun signIn(user: String, pass: String): Signed {
        val auth = createAuthApi(server, Http.client)
        val step = auth.login(user, pass, null)
        check(step == LoginStep.SignedIn) { "login of $user ended at $step" }
        val minted = auth.mintToken("AddFoodFlow ${UUID.randomUUID().toString().take(6)}")
        val apis = createApis(Session(server, minted.token, minted.id, user, auth.sessionCookie()), Http.client)
        return Signed(apis, minted.id) { runCatching { apis.auth.revokeToken(minted.id) } }
    }

    /** The friend is linked and shares saved foods; each side has one saved food to see. */
    private suspend fun seed(user: Signed, friend: Signed) {
        val userMe = user.apis.me.me()
        val friendMe = friend.apis.me.me()
        if (user.apis.links.links().data.none { it.userId == friendMe.user.id }) {
            val pending = friend.apis.links.links().pending
            val incoming = pending.incoming.firstOrNull { it.email.equals(userMe.user.email, true) }
            if (incoming != null) {
                friend.apis.links.accept(incoming.id, UUID.randomUUID().toString())
            } else {
                user.apis.links.request(friendEmail, UUID.randomUUID().toString())
                val req = friend.apis.links.links().pending.incoming.first { it.email.equals(userMe.user.email, true) }
                friend.apis.links.accept(req.id, UUID.randomUUID().toString())
            }
        }
        friend.apis.links.update(userMe.user.id, LinkPatch(sharesToThem = Optional.Value(SharesPatch(savedfoods = Optional.Value(true)))))
        if (friend.apis.foods.saved().none { it.name == FRIEND_FOOD }) {
            friend.apis.foods.create(SavedFoodInput(FRIEND_FOOD, calories = Optional.Value(420), emoji = Optional.Value("🍰")), UUID.randomUUID().toString())
        }
        if (user.apis.foods.saved().none { it.name == OWN_FOOD }) {
            user.apis.foods.create(SavedFoodInput(OWN_FOOD, calories = Optional.Value(180), emoji = Optional.Value("🥣")), UUID.randomUUID().toString())
        }
        // A rerun starts from a clean Settings list.
        user.apis.foods.saved().filter { it.name == SETTINGS_FOOD || it.name == SAVED_AS_FOOD }.forEach { user.apis.foods.delete(it.id) }
    }

    private fun grantCamera() {
        device.executeShellCommand("pm grant ${context.packageName} android.permission.CAMERA")
    }

    /** Back closes only the keyboard when it is up; the screenshots compare layouts without it. */
    private fun hideKeyboard() {
        if (device.executeShellCommand("dumpsys input_method").contains("mInputShown=true")) {
            device.pressBack()
            compose.waitForIdle()
        }
    }

    private fun shotAs(m: Mode, name: String) {
        hideKeyboard()
        compose.waitForIdle()
        Thread.sleep(700)
        device.executeShellCommand("mkdir -p $SHOTS")
        device.executeShellCommand("screencap -p $SHOTS/${m.name.lowercase()}-$name.png")
    }

    private var host: ActivityScenario<ComponentActivity>? = null

    /** Hosts the sheet for [date] over an empty page with a toast host and a "save entry as food" trigger. */
    private fun hostSheet(apis: Apis, me: Me, date: String, dark: Boolean, lastEntry: () -> Entry?) {
        host?.close()
        host = ActivityScenario.launch(ComponentActivity::class.java).onActivity { a ->
            a.setContent {
                SchautrackTheme(if (dark) ThemePref.Dark else ThemePref.Light) {
                    val toasts = remember { StToastState() }
                    var open by remember { mutableStateOf(true) }
                    val scope = rememberCoroutineScope()
                    CompositionLocalProvider(LocalStToastState provides toasts) {
                        val save = rememberSaveEntryAsFood(apis) {}
                        Box(Modifier.fillMaxSize().background(LocalStColors.current.background)) {
                            Column(Modifier.align(Alignment.Center)) {
                                StButton("Open", { open = true }, Modifier.testTag("host-open"))
                                StButton("Save last entry as food", { lastEntry()?.let { e -> scope.launch { save(e) } } }, Modifier.testTag("host-save-as-food"))
                            }
                            StToastHost(toasts, Modifier.align(Alignment.BottomCenter))
                        }
                        if (open) AddFoodSheet(apis, me, NavState(), date, onDismiss = { open = false }, onSaved = {}, onSessionExpired = {})
                    }
                }
            }
        }
    }

    @Test
    fun addFood() {
        require(friendEmail.isNotEmpty() && friendPassword.isNotEmpty()) { "pass -e friendEmail and -e friendPassword" }
        grantCamera()
        val user = runBlocking { signIn(email, password) }
        val friend = runBlocking { signIn(friendEmail, friendPassword) }
        try {
            runBlocking { seed(user, friend) }
            settingsSection()
            sheet(user.apis)
        } finally {
            host?.close()
            runBlocking {
                user.revoke()
                friend.revoke()
            }
        }
    }

    /** Settings → Saved foods in the real app: + New with an expression, then the list. */
    private fun settingsSection() {
        launch()
        login()
        compose.onNodeWithTag("tab-settings").performClick()
        waitForTag("saved-foods-manage")
        compose.onNodeWithTag("saved-foods-manage").performScrollTo()
        shot("settings-saved-foods-card")
        compose.onNodeWithTag("saved-foods-manage").performClick()
        waitForTag("saved-foods-sheet")
        waitForTag("saved-foods-new")
        compose.onNodeWithTag("saved-foods-new").performClick()
        compose.onNodeWithTag("saved-foods-name").performTextReplacement(SETTINGS_FOOD)
        compose.onNodeWithTag("saved-foods-emoji").performTextReplacement("🍞")
        compose.onNodeWithTag("saved-foods-calories").performTextReplacement("2*45")
        compose.onNodeWithTag("saved-foods-save").performClick()
        compose.waitUntil(15_000) { compose.onAllNodes(hasText(SETTINGS_FOOD)).fetchSemanticsNodes().isNotEmpty() && compose.onAllNodes(hasTestTag("saved-foods-draft")).fetchSemanticsNodes().isEmpty() }
        compose.onNode(hasText("90 kcal", substring = true)).assertExists()
        shot("settings-saved-foods")
        setTheme(Mode.Dark)
        compose.onNodeWithTag("tab-settings").performClick()
        waitForTag("saved-foods-manage")
        compose.onNodeWithTag("saved-foods-manage").performScrollTo().performClick()
        waitForTag("saved-foods-sheet")
        shot("settings-saved-foods")
        device.pressBack()
        setTheme(Mode.Light)
        logout()
        scenario.close()
    }

    /** Opens the hosted sheet once the previous one has gone, so the tap cannot land on its closing scrim. */
    private fun reopen() {
        compose.waitUntil(15_000) { compose.onAllNodes(androidx.compose.ui.test.hasTestTag("add-food-sheet")).fetchSemanticsNodes().isEmpty() }
        compose.onNodeWithTag("host-open").performClick()
    }

    private fun sheet(apis: Apis) {
        val me = runBlocking { apis.me.me() }
        val date = me.server.today
        var last: Entry? = null
        fun entries() = runBlocking { apis.entries.list(LocalDate.parse(date)) }
        // A rerun must not pass on a previous run's entries.
        entries().forEach { e -> runBlocking { apis.entries.delete(e.id) } }

        // 1. Manual with an expression.
        hostSheet(apis, me, date, dark = false) { last }
        waitForTag("add-food-sheet")
        compose.onNodeWithTag("entry-name").performTextReplacement("L2 Manual")
        compose.onNodeWithTag("entry-calories").performTextReplacement("2*150+30")
        compose.onNodeWithTag("entry-calories-preview", useUnmergedTree = true).assertTextContains("= 330")
        shotAs(Mode.Light, "addfood-manual")
        compose.onNodeWithTag("entry-save").performClick()
        compose.waitUntil(15_000) { entries().any { it.name == "L2 Manual" } }
        last = entries().first { it.name == "L2 Manual" }
        assertEquals(330, last!!.calories)

        // 2. Saved → Track (own food via /track, then a friend's via a plain entry).
        reopen()
        waitForTag("add-food-saved")
        compose.onNodeWithTag("add-food-saved").performClick()
        compose.waitUntil(15_000) { compose.onAllNodes(hasText(FRIEND_FOOD, substring = true)).fetchSemanticsNodes().isNotEmpty() }
        compose.onNode(hasText(OWN_FOOD, substring = true)).assertExists()
        shotAs(Mode.Light, "addfood-saved")
        compose.onNode(hasTestTag("saved-group-me")).assertExists()
        compose.onNode(hasText(OWN_FOOD, substring = true)).performClick()
        compose.waitUntil(15_000) { entries().any { it.name?.endsWith(OWN_FOOD) == true } } // the server names it "🥣 L2 Oats"
        reopen()
        waitForTag("add-food-saved")
        compose.onNodeWithTag("add-food-saved").performClick()
        compose.waitUntil(15_000) { compose.onAllNodes(hasText(FRIEND_FOOD, substring = true)).fetchSemanticsNodes().isNotEmpty() }
        compose.onNode(hasText(FRIEND_FOOD, substring = true)).performClick()
        compose.waitUntil(15_000) { entries().any { it.name == "🍰 $FRIEND_FOOD" && it.calories == 420 } }

        // 3. Photo: without a key the server reports a cap of 0 and Photo is hidden, as the web hides its AI button.
        reopen()
        waitForTag("add-food-sheet")
        if (me.user.ai.dailyLimit == 0) {
            compose.onNodeWithTag("add-food-photo").assertDoesNotExist()
        } else if (me.server.features.aiEstimate && "ai:estimate" in me.token.scopes) {
            compose.onNodeWithTag("add-food-photo").performClick()
            // First use: the configured provider is named and nothing is picked before the user agrees.
            if (me.user.ai.provider != null && !me.user.ai.photoConsent) {
                waitForTag("ai-photo-consent")
                compose.onNode(hasText(me.user.ai.provider!!, substring = true)).assertExists()
                shotAs(Mode.Light, "addfood-photo-consent")
                compose.onNodeWithTag("ai-photo-consent-accept").performClick()
            }
            waitForTag("photo-estimate")
            me.user.ai.provider?.let { compose.onNodeWithTag("ai-provider-notice").assertExists() }
            if (me.user.ai.remaining == 0) {
                compose.onNodeWithTag("ai-limit").assertExists()
                compose.onNodeWithTag("photo-estimate").assertIsNotEnabled()
                compose.onNodeWithTag("photo-camera").assertIsNotEnabled()
            } else {
                compose.onNodeWithTag("photo-camera").assertIsEnabled()
            }
            shotAs(Mode.Light, "addfood-photo")
            device.pressBack() // Back returns to Manual, the sheet stays open
            waitForTag("entry-name")
        }

        // 4. Scan: the camera view, then a typed code (Open Food Facts), Add Entry → Manual prefilled → Track.
        assertTrue("barcode feature off on $server", me.server.features.barcode)
        compose.onNodeWithTag("add-food-scan").performClick()
        waitForTag("scan-code")
        shotAs(Mode.Light, "addfood-scan")
        compose.onNodeWithTag("scan-code").performTextReplacement("3017620422003")
        compose.onNodeWithTag("scan-lookup").performClick()
        waitForTag("scan-result", 45_000)
        compose.onNodeWithTag("scan-grams").performTextReplacement("15")
        compose.onNodeWithTag("scan-kcal").assertTextContains("81", substring = true)
        shotAs(Mode.Light, "addfood-scan-result")
        compose.onNodeWithTag("scan-add").performClick()
        waitForTag("entry-name")
        compose.onNodeWithTag("entry-name").assertTextContains("Nutella", substring = true)
        compose.onNodeWithTag("entry-save").performClick()
        compose.waitUntil(15_000) { entries().any { it.name?.contains("Nutella") == true && it.calories == 81 } }

        // 5. Save the manual entry as a food (L1's entry menu calls the same function).
        compose.onNodeWithTag("host-save-as-food").performClick()
        compose.waitUntil(15_000) { runBlocking { apis.foods.saved() }.any { it.name == "L2 Manual" } }
        waitForTag("toast")

        // Dark: the manual and saved views for the side-by-side.
        hostSheet(apis, me, date, dark = true) { last }
        waitForTag("add-food-sheet")
        compose.onNodeWithTag("entry-name").performTextReplacement("L2 Manual")
        compose.onNodeWithTag("entry-calories").performTextReplacement("2*150+30")
        shotAs(Mode.Dark, "addfood-manual")
        compose.onNodeWithTag("add-food-saved").performClick()
        compose.waitUntil(15_000) { compose.onAllNodes(hasText(FRIEND_FOOD, substring = true)).fetchSemanticsNodes().isNotEmpty() }
        shotAs(Mode.Dark, "addfood-saved")

        // Leave the account's lists as they were for a rerun.
        runBlocking {
            apis.foods.saved().filter { it.name == "L2 Manual" }.forEach { apis.foods.delete(it.id) }
        }
    }

    companion object {
        const val OWN_FOOD = "L2 Oats"
        const val FRIEND_FOOD = "L2 Friend Cake"
        const val SETTINGS_FOOD = "L2 Toast"
        const val SAVED_AS_FOOD = "L2 Manual"
    }
}
