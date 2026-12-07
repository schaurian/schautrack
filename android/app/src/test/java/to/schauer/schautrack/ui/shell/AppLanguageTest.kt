package to.schauer.schautrack.ui.shell

import android.app.LocaleManager
import androidx.activity.ComponentActivity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import to.schauer.schautrack.ui.FakeStore

/** Review round 1 (row 35): the account's language applies once, and below API 33 through the activity's context. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class AppLanguageTest {
    private val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
    private val locales get() = activity.getSystemService(LocaleManager::class.java).applicationLocales

    @Test
    fun `API 33+ sets the per-app locale once, and Automatic clears it`() {
        val store = FakeStore()
        assertTrue(AppLanguage.apply(activity, store, "de"))
        assertEquals("de", store.appLanguage)
        assertEquals("de", locales.toLanguageTags())
        // Applying the same language again (the next start) changes nothing, so it cannot loop.
        assertFalse(AppLanguage.apply(activity, store, "de"))

        assertTrue(AppLanguage.apply(activity, store, null))
        assertEquals(null, store.appLanguage)
        assertTrue(locales.isEmpty)
    }

    @Test
    fun `below API 33 the context is localised from the stored language`() {
        val wrapped = AppLanguage.wrap(activity, "fr", sdk = 30)
        assertEquals("fr", wrapped.resources.configuration.locales[0].language)
        // 33+ and Automatic leave the context alone.
        assertSame(activity, AppLanguage.wrap(activity, "fr", sdk = 33))
        assertSame(activity, AppLanguage.wrap(activity, null, sdk = 30))
    }

    @Test
    fun `below API 33 apply stores the language for the recreated activity`() {
        val store = FakeStore()
        assertTrue(AppLanguage.apply(activity, store, "it", sdk = 30))
        assertEquals("it", store.appLanguage)
        assertTrue("the framework locale is left alone below 33", locales.isEmpty)
    }
}
