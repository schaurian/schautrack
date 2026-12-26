package to.schauer.schautrack.ui.auth

import to.schauer.schautrack.AppConfig
import to.schauer.schautrack.data.model.OidcProvider
import to.schauer.schautrack.ssoOffered
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * App Store guideline 4.8: an iOS app that offers a third-party login (Google, or any OIDC
 * provider) must offer Sign in with Apple next to it. The server has no Sign in with Apple, so
 * iOS offers no SSO sign-in at all. Changing this needs Sign in with Apple first.
 */
class SsoGateTest {
    private val saved = AppConfig.platformName

    @AfterTest
    fun restore() {
        AppConfig.platformName = saved
    }

    @Test
    fun iosNeverOffersSsoSignIn() {
        assertFalse(ssoOffered("iOS"), "SSO on iOS requires Sign in with Apple (guideline 4.8)")
    }

    @Test
    fun androidKeepsSso() {
        assertTrue(ssoOffered("Android"))
    }

    @Test
    fun registerHidesSignUpWithProviderOnIos() {
        val state = RegisterState(phase = RegisterPhase.Credentials, oidc = OidcProvider(label = "Google", slug = "google"))
        AppConfig.platformName = "Android"
        assertTrue(state.showSso, "precondition: the provider is offered where SSO is allowed")
        AppConfig.platformName = "iOS"
        assertFalse(state.showSso, "an iOS register screen must not show \"Sign up with Google\"")
    }
}
