package to.schauer.schautrack.e2e

import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.uiautomator.By
import androidx.test.uiautomator.Until
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import java.net.HttpURLConnection
import java.net.URL

/**
 * Review finding 25: SSO end to end, against the local server configured with
 * the stub issuer `cmd/mock-oidc` (reverse-forwarded on :9400, like the server
 * on :3000). The Custom Tab is the device's Chrome; the confirm page's
 * Continue is pressed through UI Automator, as a user would.
 *
 * 1. SSO sign-in: the issuer answers as [ssoEmail] (a verified email of an
 *    existing account, which the server links on first sign-in), the app
 *    lands in the shell.
 * 2. SSO link: signed in by password as [email], Account → Single sign-on →
 *    Link, Continue, and the sheet shows the provider as linked.
 *
 * Instrumentation arguments: `issuer` (default http://localhost:9400),
 * `ssoEmail`, `email` / `password` (the account the link test signs in as).
 */
@RunWith(AndroidJUnit4::class)
class SsoFlow : E2eBase() {

    private val issuer: String = args.getString("issuer") ?: "http://localhost:9400"
    private val ssoEmail: String = args.getString("ssoEmail").orEmpty()

    /** Tells the stub issuer who the next sign-in is. */
    private fun identity(sub: String, mail: String) {
        val c = URL("$issuer/control/identity").openConnection() as HttpURLConnection
        try {
            c.requestMethod = "POST"
            c.doOutput = true
            c.setRequestProperty("Content-Type", "application/json")
            c.outputStream.use { it.write("""{"sub":"$sub","email":"$mail","email_verified":true}""".toByteArray()) }
            assertEquals("set the issuer's identity", 200, c.responseCode)
        } finally {
            c.disconnect()
        }
    }

    /**
     * In the Custom Tab: gets past Chrome's first-run screens if they show,
     * waits for the server's confirm page and presses Continue. The redirect
     * that follows brings the app back.
     */
    private fun continueInBrowser(shotName: String) {
        val deadline = System.currentTimeMillis() + 60_000
        while (System.currentTimeMillis() < deadline) {
            device.findObject(By.text("Use without an account"))?.click()
            device.findObject(By.text("No thanks"))?.click()
            device.findObject(By.text("Accept & continue"))?.click()
            if (device.hasObject(By.text("Continue in the Schautrack app?"))) break
            Thread.sleep(500)
        }
        device.wait(Until.hasObject(By.text("Continue in the Schautrack app?")), 5_000)
        shot(shotName)
        val button = device.wait(Until.findObject(By.text("Continue").clickable(true)), 10_000)
            ?: device.findObject(By.text("Continue")) ?: error("no Continue on the confirm page")
        button.click()
    }

    @Test
    fun ssoSignInAndLink() {
        require(ssoEmail.isNotEmpty() && email.isNotEmpty()) { "pass -e ssoEmail, -e email and -e password" }

        // 1. SSO sign-in.
        identity("e2e-sso-login", ssoEmail)
        launch()
        waitForTag("login-server")
        compose.onNodeWithTag("login-server").performTextReplacement(server)
        // The SSO button appears once the server's auth info has loaded.
        waitForTag("login-sso", 30_000)
        shot("login-sso")
        compose.onNodeWithTag("login-sso").performScrollTo().performClick()
        continueInBrowser("sso-confirm")
        waitForTag("app-shell", 60_000)
        shot("sso-signed-in")
        logout()

        // 2. SSO link from Account, signed in by password as another account.
        identity("e2e-sso-link", "e2e-link@idp.test")
        login()
        compose.onNodeWithTag("tab-account").performClick()
        waitForTag("account-sso")
        compose.onNodeWithTag("account-sso").performScrollTo().performClick()
        waitForTag("sso-link")
        compose.onNodeWithTag("sso-link").performClick()
        continueInBrowser("sso-link-confirm")
        compose.waitUntil(60_000) { compose.onAllNodes(androidx.compose.ui.test.hasTestTag("sso-link")).fetchSemanticsNodes().isEmpty() }
        shot("sso-linked")
    }
}
