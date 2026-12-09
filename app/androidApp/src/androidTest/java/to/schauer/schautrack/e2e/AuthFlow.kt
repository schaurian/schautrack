package to.schauer.schautrack.e2e

import android.os.Build
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.json.JSONObject
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.net.HttpURLConnection
import java.net.URL
import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * L6's flow against the local w0 server (E-local, with Mailpit reverse-forwarded
 * on :8030): register with an invite and verify the email, forgot + reset
 * password, a TOTP login, lost 2FA on the same account, and the passkey button.
 *
 * Instrumentation arguments: `invite` (a minted code), `regEmail` (a fresh
 * address), `totpEmail` / `totpPassword` / `totpSecret` (a seeded account with
 * 2FA on). SSO is skipped: the local server has no OIDC provider.
 */
@RunWith(AndroidJUnit4::class)
class AuthFlow : E2eBase() {

    private val mailpit: String = args.getString("mailpit") ?: "http://localhost:8030"
    private val invite: String = args.getString("invite").orEmpty()
    private val regEmail: String = args.getString("regEmail").orEmpty()
    private val totpEmail: String = args.getString("totpEmail").orEmpty()
    private val totpPassword: String = args.getString("totpPassword").orEmpty()
    private val totpSecret: String = args.getString("totpSecret").orEmpty()

    private fun type(tag: String, text: String) {
        waitForTag(tag)
        compose.onNodeWithTag(tag).performScrollTo().performTextReplacement(text)
    }

    private fun tap(tag: String) {
        waitForTag(tag)
        compose.onNodeWithTag(tag).performScrollTo().performClick()
    }

    private fun get(url: String): String {
        val c = URL(url).openConnection() as HttpURLConnection
        return try { c.inputStream.bufferedReader().readText() } finally { c.disconnect() }
    }

    private fun mailCount(to: String): Int =
        JSONObject(get("$mailpit/api/v1/search?query=to:${java.net.URLEncoder.encode(to, "UTF-8")}")).optInt("messages_count", 0)

    /** Waits for a mail to [to] beyond [before] and returns the 6-digit code in the newest one. */
    private fun codeFromMail(to: String, before: Int): String {
        val deadline = System.currentTimeMillis() + 45_000
        while (System.currentTimeMillis() < deadline) {
            val search = JSONObject(get("$mailpit/api/v1/search?query=to:${java.net.URLEncoder.encode(to, "UTF-8")}"))
            if (search.optInt("messages_count", 0) > before) {
                val id = search.getJSONArray("messages").getJSONObject(0).getString("ID")
                val text = JSONObject(get("$mailpit/api/v1/message/$id")).optString("Text")
                Regex("\\b(\\d{6})\\b").find(text)?.let { return it.groupValues[1] }
            }
            Thread.sleep(1_000)
        }
        error("no code mailed to $to")
    }

    private fun totpNow(secretB32: String): String {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        var bits = 0
        var value = 0
        val out = mutableListOf<Byte>()
        for (ch in secretB32.uppercase().filter { it != '=' && it != ' ' }) {
            value = (value shl 5) or alphabet.indexOf(ch)
            bits += 5
            if (bits >= 8) { out += ((value shr (bits - 8)) and 0xFF).toByte(); bits -= 8 }
        }
        val counter = System.currentTimeMillis() / 1000 / 30
        val mac = Mac.getInstance("HmacSHA1").apply { init(SecretKeySpec(out.toByteArray(), "HmacSHA1")) }
        val h = mac.doFinal(ByteBuffer.allocate(8).putLong(counter).array())
        val o = h.last().toInt() and 0x0F
        val bin = ((h[o].toInt() and 0x7F) shl 24) or ((h[o + 1].toInt() and 0xFF) shl 16) or ((h[o + 2].toInt() and 0xFF) shl 8) or (h[o + 3].toInt() and 0xFF)
        return (bin % 1_000_000).toString().padStart(6, '0')
    }

    /** Hides the keyboard (if shown) so a screenshot shows the page, as the web capture does. */
    private fun page(name: String) {
        if (device.executeShellCommand("dumpsys input_method").contains("mInputShown=true")) device.pressBack()
        shot(name)
    }

    private fun credentials(user: String, pass: String) {
        type("login-server", server)
        type("login-email", user)
        type("login-password", pass)
        tap("login-submit")
    }

    @Test
    fun auth() {
        require(invite.isNotEmpty() && regEmail.isNotEmpty() && totpEmail.isNotEmpty() && totpSecret.isNotEmpty()) {
            "pass invite, regEmail, totpEmail, totpPassword and totpSecret"
        }
        launch()
        waitForTag("login-server")
        type("login-server", server)
        waitForTag("login-passkey") // auth info loaded: the "or" and the passkey button are on the page
        page("login")

        // 1. Register with an invite, captcha (bypassed locally), then verify the email.
        tap("login-register")
        waitForTag("register-email")
        type("register-email", regEmail)
        type("register-password", "Parity-L6-pass-1")
        type("register-confirm", "Parity-L6-pass-1")
        waitForTag("register-hint") // the invite is still empty: Continue is disabled with the web's hint
        type("register-invite", invite)
        page("register")
        val beforeVerify = mailCount(regEmail)
        tap("register-submit")
        type("register-captcha", "x")
        tap("register-submit")
        waitForTag("verify-code")
        page("verify-email")
        type("verify-code", codeFromMail(regEmail, beforeVerify))
        tap("verify-submit")
        waitForTag("app-shell", 60_000)
        logout()

        // 2. Forgot + reset password, then sign in with the new one.
        type("login-server", server)
        tap("login-forgot")
        type("forgot-email", regEmail)
        type("forgot-captcha", "x")
        page("forgot")
        val beforeReset = mailCount(regEmail)
        tap("forgot-submit")
        waitForTag("reset-code")
        type("reset-code", codeFromMail(regEmail, beforeReset))
        tap("reset-submit")
        type("reset-password", "Parity-L6-pass-2")
        type("reset-confirm", "Parity-L6-pass-2")
        tap("reset-submit")
        waitForTag("auth-notice") // "Password updated. You can now sign in."
        credentials(regEmail, "Parity-L6-pass-2")
        waitForTag("app-shell", 60_000)
        logout()

        // 3. TOTP login.
        credentials(totpEmail, totpPassword)
        waitForTag("login-code")
        page("login-2fa")
        type("login-code", totpNow(totpSecret))
        tap("login-submit")
        waitForTag("app-shell", 60_000)
        logout()

        // 4. Lost 2FA on the same account: request with email + password, verify the mailed code.
        credentials(totpEmail, totpPassword)
        tap("login-lost2fa")
        waitForTag("lost2fa-password")
        val before2fa = mailCount(totpEmail)
        tap("lost2fa-submit")
        waitForTag("lost2fa-code")
        type("lost2fa-code", codeFromMail(totpEmail, before2fa))
        tap("lost2fa-submit")
        waitForTag("auth-notice") // "2FA removed. You can now sign in."
        credentials(totpEmail, totpPassword)
        waitForTag("app-shell", 60_000) // no 2FA step any more
        logout()

        // 5. Passkey: the button follows the API level (Decided question 11).
        type("login-server", server)
        if (Build.VERSION.SDK_INT >= 34) {
            waitForTag("login-passkey")
            compose.onNodeWithTag("login-passkey").performScrollTo().assertIsDisplayed()
        } else {
            Thread.sleep(1_500)
            assertTrue(compose.onAllNodes(hasTestTag("login-passkey")).fetchSemanticsNodes().isEmpty())
        }

        setTheme(Mode.Dark)
        waitForTag("login-server")
        type("login-server", server)
        waitForTag("login-passkey")
        page("login")
        tap("login-register")
        waitForTag("register-email")
        page("register")
    }
}
