package to.schauer.schautrack.ui.auth

import android.graphics.Bitmap
import android.graphics.Canvas
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import to.schauer.schautrack.resources.Res
import to.schauer.schautrack.resources.auth__forgotpassword_captchafallbackquestion
import to.schauer.schautrack.ui.theme.SchautrackTheme
import to.schauer.schautrack.ui.theme.ThemePref
import java.time.Duration

/** The forgot-password captcha picture: parsed from the server's SVG and drawn, not only the text question. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class CaptchaImageTest {

    /** What service/captcha.go renderCaptchaSVG emits (one line kept short for the test). */
    private val serverSvg = """<svg xmlns="http://www.w3.org/2000/svg" width="150" height="50">""" +
        """<rect width="150" height="50" fill="#1a1a2e"/>""" +
        """<line x1="3" y1="40" x2="120" y2="7" stroke="#4a4a6a" stroke-width="1"/>""" +
        """<line x1="10" y1="2" x2="140" y2="48" stroke="#3a3a5a" stroke-width="1"/>""" +
        """<text x="25" y="31" font-family="monospace" font-size="26" fill="#e2e8f0" transform="rotate(-12,25,31)" text-anchor="middle">a</text>""" +
        """<text x="50" y="28" font-family="monospace" font-size="22" fill="#93c5fd" transform="rotate(7,50,28)" text-anchor="middle">B</text>""" +
        """<text x="75" y="34" font-family="monospace" font-size="24" fill="#c4b5fd" transform="rotate(0,75,34)" text-anchor="middle">3</text>""" +
        """</svg>"""

    @Test
    fun `parses the server's captcha into a background, noise lines and rotated characters`() {
        val d = parseCaptchaSvg(serverSvg)
        assertNotNull(d)
        d!!
        assertEquals(150f, d.width)
        assertEquals(50f, d.height)
        assertEquals(2, d.lines.size)
        assertEquals(listOf("a", "B", "3"), d.glyphs.map { it.char })
        assertEquals(listOf(-12f, 7f, 0f), d.glyphs.map { it.rotate })
        assertEquals(26f, d.glyphs[0].fontSize)
        assertEquals(31f, d.glyphs[0].y)
    }

    @Test
    fun `something that is not a captcha draws nothing`() {
        assertNull(parseCaptchaSvg(""))
        assertNull(parseCaptchaSvg("""<svg width="150" height="50"><rect width="150" height="50" fill="#000000"/></svg>"""))
    }

    private fun findRoot(v: View): ViewRootForTest? {
        if (v is ViewRootForTest) return v
        if (v is ViewGroup) for (i in 0 until v.childCount) findRoot(v.getChildAt(i))?.let { return it }
        return null
    }

    /** Renders CaptchaQuestion with the picture under the light theme; returns its node and the screen pixels. */
    private fun render(): Pair<SemanticsNode?, Bitmap> {
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        activity.setContent {
            SchautrackTheme(pref = ThemePref.Light) {
                CaptchaQuestion(
                    "What is one plus one?", Res.string.auth__forgotpassword_captchafallbackquestion,
                    "", {}, "Answer", "forgot-captcha", {}, svg = serverSvg, alt = "Captcha",
                )
            }
        }
        repeat(20) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(50)) }
        val root = findRoot(activity.window.decorView) ?: error("no compose root")
        var node: SemanticsNode? = null
        fun walk(n: SemanticsNode) {
            if (n.config.getOrNull(SemanticsProperties.TestTag) == "captcha-image") node = n
            n.children.forEach(::walk)
        }
        walk(root.semanticsOwner.unmergedRootSemanticsNode)
        val view = activity.window.decorView
        val bmp = Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888)
        view.draw(Canvas(bmp))
        return node to bmp
    }

    @Test
    fun `the picture shows, labelled, with its characters drawn dark on light`() {
        val (node, bmp) = render()
        assertNotNull("captcha-image node", node)
        assertEquals(listOf("Captcha"), node!!.config.getOrNull(SemanticsProperties.ContentDescription))
        val b = node.boundsInRoot
        assertTrue("picture has a size: $b", b.width > 100f && b.height > 30f)
        // Light theme: the dark captcha is inverted, so the background is light and the glyphs dark.
        var dark = 0
        var light = 0
        for (x in b.left.toInt() + 3 until b.right.toInt() - 3) for (y in b.top.toInt() + 3 until b.bottom.toInt() - 3) {
            val p = bmp.getPixel(x, y)
            val l = (android.graphics.Color.red(p) + android.graphics.Color.green(p) + android.graphics.Color.blue(p)) / 3
            if (l < 90) dark++ else if (l > 200) light++
        }
        assertTrue("background drawn light ($light px)", light > 1000)
        assertTrue("characters drawn dark ($dark px)", dark > 40)
    }
}
