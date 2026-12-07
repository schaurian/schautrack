package to.schauer.schautrack.ui.shell

import android.app.Activity
import android.app.LocaleManager
import android.content.Context
import android.content.ContextWrapper
import android.content.res.Configuration
import android.os.Build
import android.os.LocaleList
import to.schauer.schautrack.data.SessionStore

/**
 * The app's language (parity row 35), as the web's i18n does it: the account's
 * stored language (`me.user.language`) applies at sign-in and on every start
 * (web App.tsx), and a change in Settings applies at once. null follows the
 * device.
 *
 * API 33+ uses the framework's per-app locale (LocaleManager), which recreates
 * the activity itself. Below 33 there is no per-app locale for a
 * ComponentActivity, so MainActivity localises its own context from
 * [SessionStore.appLanguage] ([wrap]) and [apply] recreates it.
 */
object AppLanguage {
    /**
     * Applies [code] (null = the device's) if it is not already the app's
     * language. Returns whether anything changed; an unchanged language never
     * recreates the activity, so applying the account's language on start
     * cannot loop.
     */
    fun apply(activity: Activity, store: SessionStore, code: String?, sdk: Int = Build.VERSION.SDK_INT): Boolean {
        val tag = code?.trim()?.takeIf { it.isNotEmpty() }
        if (store.appLanguage == tag) return false
        store.appLanguage = tag
        // [sdk] lets a test take the old path; the real SDK check keeps lint's NewApi honest.
        if (sdk >= 33 && Build.VERSION.SDK_INT >= 33) {
            activity.getSystemService(LocaleManager::class.java).applicationLocales =
                if (tag == null) LocaleList.getEmptyLocaleList() else LocaleList.forLanguageTags(tag)
        } else {
            activity.recreate()
        }
        return true
    }

    /** Below API 33: [base] localised to [tag]; unchanged on 33+ (the framework does it) or with no tag. */
    fun wrap(base: Context, tag: String?, sdk: Int = Build.VERSION.SDK_INT): Context {
        if (sdk >= 33 || tag.isNullOrBlank()) return base
        val config = Configuration(base.resources.configuration)
        config.setLocales(LocaleList.forLanguageTags(tag))
        return base.createConfigurationContext(config)
    }
}

/** The activity behind a Compose [Context] (it may be wrapped). */
fun Context.findActivity(): Activity? {
    var c: Context? = this
    while (c is ContextWrapper) {
        if (c is Activity) return c
        c = c.baseContext
    }
    return null
}
