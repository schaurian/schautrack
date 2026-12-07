package to.schauer.schautrack.ui.todos

import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.boundsInRoot
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import to.schauer.schautrack.ui.theme.SchautrackTheme

/**
 * Design parity with the web's Todos card: the "1/1" count sits right after the title,
 * not pushed to the far end next to "Manage todos".
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class DayCardHeaderTest {
    @Test
    fun theMetaFollowsTheTitleInsteadOfTheActions() {
        var metaLeft = -1f
        var actionLeft = -1f
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        activity.setContent {
            SchautrackTheme {
                Box(Modifier.width(400.dp)) {
                    DayCardHeader(
                        "Todos",
                        meta = { Text("1/1", Modifier.onGloballyPositioned { metaLeft = it.boundsInRoot().left }) },
                    ) {
                        Box(Modifier.size(100.dp, 40.dp).onGloballyPositioned { actionLeft = it.boundsInRoot().left })
                    }
                }
            }
        }
        repeat(3) { shadowOf(Looper.getMainLooper()).idle() }
        val density = activity.resources.displayMetrics.density
        assertTrue("laid out: meta $metaLeft, action $actionLeft", metaLeft >= 0 && actionLeft > 0)
        // "Todos" in titleMedium is well under 120dp wide; the meta starts there, far from the action at ~300dp.
        assertTrue("meta at ${metaLeft / density}dp should follow the title, action at ${actionLeft / density}dp", metaLeft / density < 150f)
    }
}
