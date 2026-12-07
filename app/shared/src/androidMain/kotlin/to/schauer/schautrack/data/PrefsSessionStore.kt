package to.schauer.schautrack.data

import android.content.Context
import to.schauer.schautrack.data.sys.AndroidPrefsStore

/**
 * Private SharedPreferences. Nothing leaves the device: `allowBackup=false`, and
 * `data_extraction_rules.xml` excludes every domain from cloud backup and device
 * transfer (API 31+, where allowBackup alone no longer covers it). Shares `schautrack_prefs` and its `server_url` key with the old
 * WebView build, so an upgraded install keeps the server it was pointed at.
 */
class PrefsSessionStore private constructor(store: AndroidPrefsStore) : KeyedSessionStore(store, store) {
    constructor(context: Context) : this(AndroidPrefsStore(context, PREFS_NAME))

    companion object {
        const val PREFS_NAME = KeyedSessionStore.PREFS_NAME
        const val KEY_SERVER_URL = KeyedSessionStore.KEY_SERVER_URL
        const val KEY_THEME = KeyedSessionStore.KEY_THEME
        const val KEY_DARK_BASE = KeyedSessionStore.KEY_DARK_BASE
        const val KEY_APP_LANGUAGE = KeyedSessionStore.KEY_APP_LANGUAGE
        const val DEFAULT_THEME = KeyedSessionStore.DEFAULT_THEME
        const val DEFAULT_DARK_BASE = KeyedSessionStore.DEFAULT_DARK_BASE
    }
}
