package to.schauer.schautrack.e2e

import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasAnyDescendant
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The account's data tools on any server, with nothing but a signed-in
 * account (no admin, no database access): API token created (shown once) and
 * revoked, export saved, a dry-run import of that export, the Account page in
 * light and dark. AccountAdminFlow covers the same plus password, 2FA, admin
 * and delete on the local server; this one also runs against staging.
 */
@RunWith(AndroidJUnit4::class)
class AccountDataFlow : E2eBase() {

    private fun row(t: String) {
        waitForTag(t)
        compose.onNodeWithTag(t).performScrollTo().performClick()
    }

    private fun closeSheet(t: String) {
        compose.onNodeWithTag("sheet-close").performClick()
        compose.waitUntil(30_000) { compose.onAllNodesWithTag(t).fetchSemanticsNodes().isEmpty() }
    }

    @Test
    fun tokensExportImport() {
        launch()
        login()
        compose.onNodeWithTag("tab-account").performClick()
        waitForTag("account-security")
        shot("account")

        // A token: created (shown once), then revoked; this device's own token has no Revoke.
        row("account-tokens")
        waitForTag("api-token-new")
        val before = compose.onAllNodesWithTag("api-token-row").fetchSemanticsNodes().size
        assertEquals("this device's token is listed without Revoke", before - 1, compose.onAllNodesWithTag("api-token-revoke").fetchSemanticsNodes().size)
        compose.onNodeWithTag("api-token-new").performClick()
        val name = "parity-test e2e ${System.currentTimeMillis() / 1000}"
        compose.onNodeWithTag("api-token-name", useUnmergedTree = true).performTextReplacement(name)
        compose.onNodeWithTag("api-token-scope-entries:read").performScrollTo().performClick()
        compose.onNodeWithTag("api-token-create").performScrollTo().performClick()
        waitForTag("api-token-secret")
        val secret = compose.onNodeWithTag("api-token-secret", useUnmergedTree = true).fetchSemanticsNode()
            .config[SemanticsProperties.Text].joinToString("") { it.text }
        assertTrue("the secret is shown once", secret.startsWith("stk_"))
        shot("account-tokens")
        compose.onNodeWithTag("api-token-dismiss").performScrollTo().performClick()
        compose.waitUntil(15_000) { compose.onAllNodesWithTag("api-token-row").fetchSemanticsNodes().size == before + 1 }
        compose.onNode(hasTestTag("api-token-revoke") and hasAnyAncestor(hasTestTag("api-token-row") and hasAnyDescendant(hasText(name))))
            .performScrollTo().performClick()
        compose.waitUntil(15_000) { compose.onAllNodesWithTag("api-token-row").fetchSemanticsNodes().size == before }
        closeSheet("tokens-sheet")

        // Export, then a dry-run import of that file; the system picker is answered by a monitor.
        val file = java.io.File(context.cacheDir, "schautrack-data-export.json").apply { delete() }
        val inst = androidx.test.platform.app.InstrumentationRegistry.getInstrumentation()
        val result = android.app.Instrumentation.ActivityResult(
            android.app.Activity.RESULT_OK, android.content.Intent().setData(android.net.Uri.fromFile(file)),
        )
        val createDoc = inst.addMonitor(android.content.IntentFilter(android.content.Intent.ACTION_CREATE_DOCUMENT, "application/json"), result, true)
        val openDoc = inst.addMonitor(android.content.IntentFilter(android.content.Intent.ACTION_OPEN_DOCUMENT, "*/*"), result, true)
        row("account-export")
        compose.waitUntil(60_000) { file.length() > 0 }
        compose.waitUntil(15_000) { compose.onAllNodes(hasText("Export saved.")).fetchSemanticsNodes().isNotEmpty() }
        assertTrue("export is the account's JSON", file.readText().trimStart().startsWith("{"))
        row("account-import")
        waitForTag("import-sheet")
        compose.onNodeWithTag("import-choose").performClick()
        waitForTag("import-dry-run", 30_000)
        shot("account-import")
        assertEquals(1, createDoc.hits)
        assertEquals(1, openDoc.hits)
        inst.removeMonitor(createDoc)
        inst.removeMonitor(openDoc)
        closeSheet("import-sheet")

        setTheme(Mode.Dark)
        compose.onNodeWithTag("tab-account").performClick()
        waitForTag("account-security")
        shot("account")
        setTheme(Mode.Light)
        logout()
    }
}
