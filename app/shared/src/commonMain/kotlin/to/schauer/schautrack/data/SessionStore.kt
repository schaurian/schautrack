package to.schauer.schautrack.data

import to.schauer.schautrack.AppConfig
import to.schauer.schautrack.data.http.HttpTransport
import to.schauer.schautrack.data.http.HttpUrl.Companion.toHttpUrlOrNull
import to.schauer.schautrack.data.http.platformTransport
import to.schauer.schautrack.data.sys.KeyValueStore
import to.schauer.schautrack.data.sys.SecureStore

/** A signed-in account on one server. */
data class Session(
    val serverUrl: String,
    val token: String,
    val tokenId: Long,
    val email: String,
    val sessionCookie: String?,
)

/** Where the app keeps the server URL and the signed-in session. */
interface SessionStore {
    var serverUrl: String

    /** `light|dark|system`, per device (never on the server). Survives [clear]. */
    var themePref: String

    /** The dark theme's base colour, `#RRGGBB`. Survives [clear]. */
    var darkBase: String

    /**
     * The language the app last applied from the account or Settings (a BCP 47
     * tag), null = the device's. Survives [clear]. Below API 33 MainActivity
     * reads it to localise its context.
     */
    var appLanguage: String?

    /** The scopes the current token was minted with, for the re-scope check. Cleared by [clear]. */
    var lastScopes: List<String>

    fun load(): Session?
    fun save(session: Session)
    fun clear()

    /** Stores a rotated session cookie for the signed-in session; nothing when signed out. */
    fun saveSessionCookie(cookie: String?) {
        val s = load() ?: return
        if (s.sessionCookie != cookie) save(s.copy(sessionCookie = cookie))
    }
}

/** Writes a rotated session cookie back into the stored session, if one is signed in. */
fun SessionStore.persistSessionCookie(cookie: String?) = saveSessionCookie(cookie)

/**
 * The session over the platform stores: plain settings in [prefs], the token
 * and the session cookie in [secure] (the Keychain on iOS; on Android both are
 * the private `schautrack_prefs` file, as before, so installs keep their
 * session). The keys are the ones the Android app has always used.
 */
open class KeyedSessionStore(
    private val prefs: KeyValueStore,
    private val secure: SecureStore,
    private val defaultServer: () -> String = { AppConfig.defaultServer },
) : SessionStore {

    override var serverUrl: String
        get() = ServerUrl.effectiveServerUrl(prefs.getString(KEY_SERVER_URL), defaultServer())
        set(value) = prefs.putString(KEY_SERVER_URL, value)

    override var themePref: String
        get() = prefs.getString(KEY_THEME) ?: DEFAULT_THEME
        set(value) = prefs.putString(KEY_THEME, value)

    override var darkBase: String
        get() = prefs.getString(KEY_DARK_BASE) ?: DEFAULT_DARK_BASE
        set(value) = prefs.putString(KEY_DARK_BASE, value)

    override var appLanguage: String?
        get() = prefs.getString(KEY_APP_LANGUAGE)?.takeIf { it.isNotBlank() }
        set(value) = prefs.putString(KEY_APP_LANGUAGE, value)

    override var lastScopes: List<String>
        get() = prefs.getString(KEY_LAST_SCOPES)?.split(' ')?.filter { it.isNotEmpty() }.orEmpty()
        set(value) = prefs.putString(KEY_LAST_SCOPES, value.joinToString(" "))

    override fun load(): Session? {
        val token = secure.read(KEY_TOKEN) ?: return null
        // A token needs the server it was minted on. iOS keeps Keychain items across an
        // uninstall but not NSUserDefaults, so a reinstall finds the token without its
        // server: the release build then built "/api/v1/" from an empty default and
        // crashed on every launch, and a debug build sent the token to staging. Such an
        // orphan is wiped, and the app starts at Login.
        val server = serverUrl
        if (prefs.getString(KEY_SERVER_URL).isNullOrBlank() || server.toHttpUrlOrNull() == null) {
            clear()
            return null
        }
        return Session(
            serverUrl = server,
            token = token,
            tokenId = prefs.getLong(KEY_TOKEN_ID) ?: 0L,
            email = prefs.getString(KEY_EMAIL).orEmpty(),
            sessionCookie = secure.read(KEY_SESSION_COOKIE),
        )
    }

    override fun save(session: Session) {
        prefs.putString(KEY_SERVER_URL, session.serverUrl)
        secure.write(KEY_TOKEN, session.token)
        prefs.putLong(KEY_TOKEN_ID, session.tokenId)
        prefs.putString(KEY_EMAIL, session.email)
        secure.write(KEY_SESSION_COOKIE, session.sessionCookie)
    }

    /**
     * Only the cookie item: this runs from network callbacks, and rewriting the token
     * too (load, then save) raced other session writes on the Keychain.
     */
    override fun saveSessionCookie(cookie: String?) {
        if (secure.read(KEY_TOKEN) == null) return
        if (secure.read(KEY_SESSION_COOKIE) != cookie) secure.write(KEY_SESSION_COOKIE, cookie)
    }

    override fun clear() {
        secure.write(KEY_TOKEN, null)
        prefs.putLong(KEY_TOKEN_ID, null)
        prefs.putString(KEY_EMAIL, null)
        secure.write(KEY_SESSION_COOKIE, null)
        prefs.putString(KEY_LAST_SCOPES, null)
    }

    companion object {
        const val PREFS_NAME = "schautrack_prefs"
        const val KEY_SERVER_URL = "server_url"
        const val KEY_TOKEN = "api_token"
        const val KEY_TOKEN_ID = "api_token_id"
        const val KEY_EMAIL = "account_email"
        const val KEY_SESSION_COOKIE = "session_cookie"
        const val KEY_THEME = "schautrack.theme"
        const val KEY_DARK_BASE = "schautrack.darkBase"
        const val KEY_APP_LANGUAGE = "schautrack.language"
        const val KEY_LAST_SCOPES = "last_scopes"
        const val DEFAULT_THEME = "system"
        const val DEFAULT_DARK_BASE = "#1A1A1A"
    }
}

/** The app's one transport. */
object Http {
    val client: HttpTransport by lazy { platformTransport() }
}
