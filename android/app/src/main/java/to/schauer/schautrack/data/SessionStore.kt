package to.schauer.schautrack.data

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit
import okhttp3.OkHttpClient
import to.schauer.schautrack.BuildConfig
import to.schauer.schautrack.UrlPolicy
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
    fun load(): Session?
    fun save(session: Session)
    fun clear()
}

/**
 * Private SharedPreferences (the app sets `allowBackup=false`, so nothing leaves
 * the device). Shares `schautrack_prefs` and its `server_url` key with the old
 * WebView build, so an upgraded install keeps the server it was pointed at.
 */
class PrefsSessionStore(context: Context) : SessionStore {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    override var serverUrl: String
        get() = UrlPolicy.effectiveServerUrl(prefs.getString(KEY_SERVER_URL, null), BuildConfig.DEFAULT_SERVER)
        set(value) = prefs.edit { putString(KEY_SERVER_URL, value) }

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
    }

    companion object {
        const val PREFS_NAME = "schautrack_prefs"
        const val KEY_SERVER_URL = "server_url"
        private const val KEY_TOKEN = "api_token"
        private const val KEY_TOKEN_ID = "api_token_id"
        private const val KEY_EMAIL = "account_email"
        private const val KEY_SESSION_COOKIE = "session_cookie"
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
