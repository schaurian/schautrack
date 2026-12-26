package to.schauer.schautrack.ui

import to.schauer.schautrack.AppConfig
import to.schauer.schautrack.ssoOffered
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

/** The iOS host identifies as iOS, which is what keeps SSO sign-in hidden there (SsoGateTest, guideline 4.8). */
class IosConfigureTest {
    private val saved = listOf(AppConfig.platformName, AppConfig.defaultServer, AppConfig.versionName, AppConfig.applicationId)
    private val savedDebug = AppConfig.isDebug

    @AfterTest
    fun restore() {
        AppConfig.platformName = saved[0]
        AppConfig.defaultServer = saved[1]
        AppConfig.versionName = saved[2]
        AppConfig.applicationId = saved[3]
        AppConfig.isDebug = savedDebug
    }

    @Test
    fun theIosHostTurnsSsoSignInOff() {
        AppConfig.platformName = "Android"
        configure()
        assertEquals("iOS", AppConfig.platformName, "configure() must set the iOS platform name")
        assertFalse(ssoOffered(), "SSO sign-in must stay hidden in the iOS app")
    }
}
