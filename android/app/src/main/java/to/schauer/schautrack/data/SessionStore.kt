package to.schauer.schautrack.data

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit
import okhttp3.OkHttpClient
import to.schauer.schautrack.BuildConfig
import java.util.concurrent.TimeUnit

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
}

/** Writes a rotated session cookie back into the stored session, if one is signed in. */
fun SessionStore.persistSessionCookie(cookie: String?) {
    val s = load() ?: return
    if (s.sessionCookie != cookie) save(s.copy(sessionCookie = cookie))
}

/**
 * Private SharedPreferences. Nothing leaves the device: `allowBackup=false`, and
 * `data_extraction_rules.xml` excludes every domain from cloud backup and device
 * transfer (API 31+, where allowBackup alone no longer covers it). Shares `schautrack_prefs` and its `server_url` key with the old
 * WebView build, so an upgraded install keeps the server it was pointed at.
 */
class PrefsSessionStore(context: Context) : SessionStore {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    override var serverUrl: String
        get() = ServerUrl.effectiveServerUrl(prefs.getString(KEY_SERVER_URL, null), BuildConfig.DEFAULT_SERVER)
        set(value) = prefs.edit { putString(KEY_SERVER_URL, value) }

    override var themePref: String
        get() = prefs.getString(KEY_THEME, null) ?: DEFAULT_THEME
        set(value) = prefs.edit { putString(KEY_THEME, value) }

    override var darkBase: String
        get() = prefs.getString(KEY_DARK_BASE, null) ?: DEFAULT_DARK_BASE
        set(value) = prefs.edit { putString(KEY_DARK_BASE, value) }

    override var appLanguage: String?
        get() = prefs.getString(KEY_APP_LANGUAGE, null)?.takeIf { it.isNotBlank() }
        set(value) = prefs.edit { if (value == null) remove(KEY_APP_LANGUAGE) else putString(KEY_APP_LANGUAGE, value) }

    override var lastScopes: List<String>
        get() = prefs.getString(KEY_LAST_SCOPES, null)?.split(' ')?.filter { it.isNotEmpty() }.orEmpty()
        set(value) = prefs.edit { putString(KEY_LAST_SCOPES, value.joinToString(" ")) }

    override fun load(): Session? {
        val token = prefs.getString(KEY_TOKEN, null) ?: return null
        return Session(
            serverUrl = serverUrl,
            token = token,
            tokenId = prefs.getLong(KEY_TOKEN_ID, 0L),
            email = prefs.getString(KEY_EMAIL, "").orEmpty(),
            sessionCookie = prefs.getString(KEY_SESSION_COOKIE, null),
        )
    }

    override fun save(session: Session) = prefs.edit {
        putString(KEY_SERVER_URL, session.serverUrl)
        putString(KEY_TOKEN, session.token)
        putLong(KEY_TOKEN_ID, session.tokenId)
        putString(KEY_EMAIL, session.email)
        putString(KEY_SESSION_COOKIE, session.sessionCookie)
    }

    override fun clear() = prefs.edit {
        remove(KEY_TOKEN)
        remove(KEY_TOKEN_ID)
        remove(KEY_EMAIL)
        remove(KEY_SESSION_COOKIE)
        remove(KEY_LAST_SCOPES)
    }

    companion object {
        const val PREFS_NAME = "schautrack_prefs"
        const val KEY_SERVER_URL = "server_url"
        private const val KEY_TOKEN = "api_token"
        private const val KEY_TOKEN_ID = "api_token_id"
        private const val KEY_EMAIL = "account_email"
        private const val KEY_SESSION_COOKIE = "session_cookie"
        const val KEY_THEME = "schautrack.theme"
        const val KEY_DARK_BASE = "schautrack.darkBase"
        const val KEY_APP_LANGUAGE = "schautrack.language"
        private const val KEY_LAST_SCOPES = "last_scopes"
        const val DEFAULT_THEME = "system"
        const val DEFAULT_DARK_BASE = "#1A1A1A"
    }
}

/** One OkHttpClient for the whole app. */
object Http {
    val client: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(90, TimeUnit.SECONDS) // AI estimates can take a while
            .writeTimeout(60, TimeUnit.SECONDS)
            .build()
    }
}
