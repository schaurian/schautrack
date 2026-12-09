package to.schauer.schautrack

/** What the host app knows about itself; MainActivity (BuildConfig) and the iOS host (Info.plist) fill it in. */
object AppConfig {
    /**
     * The server a fresh install's login form starts with. Empty for release
     * builds: there is no public hosted server, so the user types their own
     * (the field then remembers it). Staging and debug builds prefill staging.
     */
    var defaultServer: String = ""

    var versionName: String = "0.0.0"

    /** Debug builds allow screenshots of secret sheets and the test hooks. */
    var isDebug: Boolean = false

    /** The OIDC redirect scheme: Android's applicationId, iOS's bundle id. */
    var applicationId: String = "to.schauer.schautrack"

    /** "Android" or "iOS", for the token name and the issue report. */
    var platformName: String = "Android"
}

/**
 * Whether this build offers third-party sign-in (Google, or any OIDC
 * provider): on login, on register and as the Account "Single Sign-On" row.
 * Off on iOS until the server offers Sign in with Apple: App Store guideline
 * 4.8 requires it next to any other third-party login. Android and the web
 * keep it.
 */
fun ssoOffered(platformName: String = AppConfig.platformName): Boolean = platformName != "iOS"
