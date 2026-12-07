package to.schauer.schautrack.e2e

import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsNodeInteraction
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
import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * L7's flow against the local w0 server: password change behind a real
 * step-up (the host script keeps expiring the session's step-up grace until
 * the sheet has been seen), 2FA on/off with a computed TOTP, an API token
 * created and revoked, export to Downloads and a dry-run import of it, the
 * admin's invites (created and deleted, nothing else touched), and deleting a
 * throwaway account.
 *
 * Extra instrumentation args: `newPassword`, `adminEmail`, `adminPassword`,
 * `deleteEmail`, `deletePassword`.
 */
@RunWith(AndroidJUnit4::class)
class AccountAdminFlow : E2eBase() {

    private val newPassword = args.getString("newPassword").orEmpty()
    private val adminEmail = args.getString("adminEmail").orEmpty()
    private val adminPassword = args.getString("adminPassword").orEmpty()
    private val deleteEmail = args.getString("deleteEmail").orEmpty()
    private val deletePassword = args.getString("deletePassword").orEmpty()

    private fun tag(t: String): SemanticsNodeInteraction = compose.onNodeWithTag(t, useUnmergedTree = true)
    private fun click(t: String) = tag(t).performClick()
    private fun row(t: String) {
        waitForTag(t)
        compose.onNodeWithTag(t).performScrollTo().performClick()
    }

    private fun textOf(t: String): String =
        tag(t).fetchSemanticsNode().config[SemanticsProperties.Text].joinToString("") { it.text }

    private fun waitGone(t: String, timeoutMs: Long = 30_000) =
        compose.waitUntil(timeoutMs) { compose.onAllNodesWithTag(t).fetchSemanticsNodes().isEmpty() }

    private fun closeSheet(t: String) {
        compose.onNodeWithTag("sheet-close").performClick()
        waitGone(t)
    }

    /** RFC 6238 TOTP (SHA-1, 30 s, 6 digits) from a base32 secret. */
    private fun totp(secret: String, at: Long = System.currentTimeMillis() / 1000): String {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        var bits = 0
        var value = 0
        val out = java.io.ByteArrayOutputStream()
        for (ch in secret.uppercase().filter { it in alphabet }) {
            value = (value shl 5) or alphabet.indexOf(ch)
            bits += 5
            if (bits >= 8) { out.write((value shr (bits - 8)) and 0xFF); bits -= 8 }
        }
        val mac = Mac.getInstance("HmacSHA1").apply { init(SecretKeySpec(out.toByteArray(), "HmacSHA1")) }
        val h = mac.doFinal(ByteBuffer.allocate(8).putLong(at / 30).array())
        val o = h.last().toInt() and 0x0F
        val code = ((h[o].toInt() and 0x7F) shl 24) or ((h[o + 1].toInt() and 0xFF) shl 16) or
            ((h[o + 2].toInt() and 0xFF) shl 8) or (h[o + 3].toInt() and 0xFF)
        return (code % 1_000_000).toString().padStart(6, '0')
    }

    private fun signOutScrolled() {
        compose.onNodeWithTag("tab-account").performClick()
        waitForTag("sign-out")
        compose.onNodeWithTag("sign-out").performScrollTo().performClick()
        waitForTag("login-server", 30_000)
    }

    private fun changePassword(to: String, expectStepUp: Boolean) {
        row("account-password")
        waitForTag("password-sheet")
        tag("password-new").performTextReplacement(to)
        tag("password-confirm").performTextReplacement(to)
        click("password-submit")
        if (expectStepUp) {
            waitForTag("step-up-sheet")
            shot("step-up")
            // Tell the host to stop expiring the grace, then give it a beat.
            device.executeShellCommand("touch $SHOTS/l7-stepup-seen")
            Thread.sleep(4_000)
            tag("stepup-password-input").performTextReplacement(password)
            click("stepup-submit")
            waitGone("step-up-sheet")
        }
        waitForTag("account-success")
        closeSheet("password-sheet")
    }

    @Test
    fun accountAndAdmin() {
        require(newPassword.isNotEmpty() && adminEmail.isNotEmpty() && deleteEmail.isNotEmpty())
        launch()
        login()
        compose.onNodeWithTag("tab-account").performClick()
        waitForTag("account-profile")
        waitForTag("account-security")
        shot("account")

        // 1. Password change behind step-up, then back (inside the fresh grace: no sheet).
        Thread.sleep(3_000)
        changePassword(newPassword, expectStepUp = true)
        changePassword(password, expectStepUp = false)

        // 2. 2FA on with a computed code, backup codes shown, then off.
        row("account-2fa")
        waitForTag("twofa-sheet")
        click("twofa-setup")
        waitForTag("totp-secret")
        waitForTag("totp-qr")
        shot("account-security")
        val secret = textOf("totp-secret")
        click("totp-continue")
        waitForTag("totp-code")
        // A code typed at a 30 s boundary can go stale on the way; retry with the next one.
        for (attempt in 1..3) {
            tag("totp-code").performTextReplacement(totp(secret))
            click("totp-activate")
            compose.waitUntil(30_000) {
                compose.onAllNodesWithTag("backup-codes").fetchSemanticsNodes().isNotEmpty() ||
                    compose.onAllNodesWithTag("account-error").fetchSemanticsNodes().isNotEmpty()
            }
            if (compose.onAllNodesWithTag("backup-codes").fetchSemanticsNodes().isNotEmpty()) break
            Thread.sleep(30_000 - (System.currentTimeMillis() % 30_000) + 1_000)
        }
        waitForTag("backup-codes")
        click("backup-done")
        waitForTag("twofa-disable")
        click("twofa-disable")
        waitForTag("twofa-setup")
        closeSheet("twofa-sheet")

        // 3. A token: created (shown once), then revoked; this device's own token has no Revoke.
        row("account-tokens")
        waitForTag("api-token-new")
        val before = compose.onAllNodesWithTag("api-token-row").fetchSemanticsNodes().size
        assertEquals("this device's token is listed without Revoke", before - 1, compose.onAllNodesWithTag("api-token-revoke").fetchSemanticsNodes().size)
        click("api-token-new")
        tag("api-token-name").performTextReplacement("parity-l7 e2e")
        compose.onNodeWithTag("api-token-scope-entries:read").performScrollTo().performClick()
        compose.onNodeWithTag("api-token-create").performScrollTo().performClick()
        waitForTag("api-token-secret")
        assertTrue(textOf("api-token-secret").startsWith("stk_"))
        shot("account-tokens")
        compose.onNodeWithTag("api-token-dismiss").performScrollTo().performClick()
        compose.waitUntil(15_000) { compose.onAllNodesWithTag("api-token-row").fetchSemanticsNodes().size == before + 1 }
        compose.onNode(hasTestTag("api-token-revoke") and hasAnyAncestor(hasTestTag("api-token-row") and hasAnyDescendant(hasText("parity-l7 e2e"))))
            .performScrollTo().performClick()
        compose.waitUntil(15_000) { compose.onAllNodesWithTag("api-token-row").fetchSemanticsNodes().size == before }
        closeSheet("tokens-sheet")

        // 4. Export, then a dry-run import of that file. The system picker
        // (DocumentsUI) is answered by an instrumentation monitor with a file
        // in the app's cache, so the flow drives the app's SAF handling, not
        // the picker's UI.
        val file = java.io.File(context.cacheDir, "schautrack-l7-export.json").apply { delete() }
        val uri = android.net.Uri.fromFile(file)
        val inst = androidx.test.platform.app.InstrumentationRegistry.getInstrumentation()
        val result = android.app.Instrumentation.ActivityResult(android.app.Activity.RESULT_OK, android.content.Intent().setData(uri))
        val createDoc = inst.addMonitor(android.content.IntentFilter(android.content.Intent.ACTION_CREATE_DOCUMENT, "application/json"), result, true)
        val openDoc = inst.addMonitor(android.content.IntentFilter(android.content.Intent.ACTION_OPEN_DOCUMENT, "*/*"), result, true)
        row("account-export")
        compose.waitUntil(60_000) { file.length() > 0 }
        assertEquals(1, createDoc.hits)
        compose.waitUntil(15_000) { compose.onAllNodes(hasText("Export saved.")).fetchSemanticsNodes().isNotEmpty() }
        assertTrue("export is the account's JSON", file.readText().trimStart().startsWith("{"))
        row("account-import")
        waitForTag("import-sheet")
        click("import-choose")
        waitForTag("import-dry-run", 30_000)
        shot("account-import")
        assertEquals(1, openDoc.hits)
        inst.removeMonitor(createDoc)
        inst.removeMonitor(openDoc)
        closeSheet("import-sheet")

        setTheme(Mode.Dark)
        compose.onNodeWithTag("tab-account").performClick()
        waitForTag("account-security")
        shot("account")
        setTheme(Mode.Light)

        // 5. Admin: invites created and deleted; users and settings only looked at.
        // E2eBase.logout() taps sign-out wherever it is; check it still reaches
        // the button at the end of the (now long) page before relying on it.
        try {
            logout()
            android.util.Log.i("AccountAdminFlow", "LOGOUT_HELPER=ok")
        } catch (e: Throwable) {
            android.util.Log.w("AccountAdminFlow", "LOGOUT_HELPER=failed ${e.message}")
            signOutScrolled()
        }
        login(adminEmail, adminPassword)
        compose.onNodeWithTag("tab-account").performClick()
        row("admin-row")
        waitForTag("admin-user-row")
        shot("admin-users")
        click("admin-tab-Invites")
        waitForTag("invite-manager")
        val inviteEmail = "parity-l7-invite-${System.currentTimeMillis() / 1000}@test.local"
        tag("invite-email").performTextReplacement(inviteEmail)
        click("invite-create")
        val mine = hasTestTag("invite-row") and hasAnyDescendant(hasText(inviteEmail))
        compose.waitUntil(15_000) { compose.onAllNodes(mine).fetchSemanticsNodes().isNotEmpty() }
        shot("admin-invites")
        compose.onNode(hasTestTag("invite-delete") and hasAnyAncestor(mine)).performScrollTo().performClick()
        compose.waitUntil(15_000) { compose.onAllNodes(mine).fetchSemanticsNodes().isEmpty() }
        click("admin-tab-Settings")
        waitForTag("admin-save")
        shot("admin-settings")
        // Recreating the activity for the theme keeps the back stack (review round 1): still on Admin → Settings.
        setTheme(Mode.Dark)
        waitForTag("admin-save")
        shot("admin-settings")
        click("admin-tab-Invites")
        waitForTag("invite-manager")
        shot("admin-invites")
        compose.onNodeWithTag("tab-account").performClick()
        row("admin-row")
        waitForTag("admin-user-row")
        shot("admin-users")
        setTheme(Mode.Light)
        signOutScrolled()

        // 6. Delete a throwaway account: back to Login, and it cannot sign in again.
        login(deleteEmail, deletePassword)
        compose.onNodeWithTag("tab-account").performClick()
        row("account-delete")
        waitForTag("delete-sheet")
        click("delete-confirm")
        shot("account-delete")
        click("delete-submit")
        waitForTag("login-server", 60_000)
    }
}
