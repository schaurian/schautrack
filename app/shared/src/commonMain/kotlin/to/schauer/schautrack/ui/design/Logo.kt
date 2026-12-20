package to.schauer.schautrack.ui.design

import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.ui.theme.LocalStColors
import androidx.compose.ui.draw.clip
import androidx.compose.ui.Alignment
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import to.schauer.schautrack.ui.theme.brandBorder
import to.schauer.schautrack.ui.theme.VectorInk

/**
 * The Schautrack mark, as the web's components/app/Logo.tsx draws it: a plate
 * (circle outline) with a crossed fork and spoon.
 */
object LogoMark {
    val vector: ImageVector by lazy {
        val b = ImageVector.Builder(name = "logo", defaultWidth = 32.dp, defaultHeight = 32.dp, viewportWidth = 32f, viewportHeight = 32f)
        fun path(d: String, w: Float = 2f) = b.addPath(
            pathData = addPathNodes(d), stroke = SolidColor(VectorInk), strokeLineWidth = w,
            strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round,
        )
        path(circle(16f, 16f, 14f))
        path("M13.8 13.8 22 22")
        // <ellipse cx=11.5 cy=11.5 rx=3.6 ry=2.3 transform=rotate(45)>
        path("M8.954 8.954A3.6 2.3 45 1 0 14.046 14.046A3.6 2.3 45 1 0 8.954 8.954z")
        path("M18.5 13.5 10 22")
        path("M17.1 12.1 19.9 14.9")
        path("M17.1 12.1 20.3 8.9 M18.5 13.5 21.7 10.3 M19.9 14.9 23.1 11.7", 1.25f)
        b.build()
    }
}

/**
 * The web's Logo: the mark on the purple brand tile (rx 7 of 32), the mark
 * scaled to 22/32 of the tile in `brandFg`, as on the app icon. The 1dp edge
 * is `brandBorder`, which only shows on dark.
 */
@Composable
fun Logo(modifier: Modifier = Modifier, size: Dp = 32.dp, contentDescription: String? = null) {
    val c = LocalStColors.current
    val shape = RoundedCornerShape(size * (7f / 32f))
    Box(
        modifier.size(size).clip(shape).background(c.brand).border(1.dp, c.brandBorder, shape),
        contentAlignment = Alignment.Center,
    ) {
        Icon(LogoMark.vector, contentDescription = contentDescription, modifier = Modifier.size(size * (22f / 32f)), tint = c.brandFg)
    }
}
