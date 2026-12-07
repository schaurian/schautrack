package to.schauer.schautrack

/** What the host app knows about itself; MainActivity (BuildConfig) and the iOS host (Info.plist) fill it in. */
object AppConfig {
    /** The hosted server a fresh install points at. */
    var defaultServer: String = "https://production.schautrack.com"

    var versionName: String = "0.0.0"

    /** Debug builds allow screenshots of secret sheets and the test hooks. */
    var isDebug: Boolean = false

    /** The OIDC redirect scheme: Android's applicationId, iOS's bundle id. */
    var applicationId: String = "to.schauer.schautrack"

    /** "Android" or "iOS", for the token name and the issue report. */
    var platformName: String = "Android"
}
