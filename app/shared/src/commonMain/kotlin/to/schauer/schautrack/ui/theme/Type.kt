package to.schauer.schautrack.ui.theme

import to.schauer.schautrack.resources.*
import androidx.compose.material3.Typography
import androidx.compose.ui.text.TextStyle
import org.jetbrains.compose.resources.Font
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/** Noto Sans only (redesign plan, Decided question 16); bundled in composeResources/font, OFL. */
@Composable
fun notoSans(): FontFamily = FontFamily(
    Font(Res.font.noto_sans_regular, FontWeight.Normal),
    Font(Res.font.noto_sans_medium, FontWeight.Medium),
    Font(Res.font.noto_sans_semibold, FontWeight.SemiBold),
    Font(Res.font.noto_sans_bold, FontWeight.Bold),
)

private fun FontFamily.style(size: Int, line: Int, weight: FontWeight = FontWeight.Normal, tracking: Double = 0.0, features: String? = null) =
    TextStyle(
        fontFamily = this, fontWeight = weight, fontSize = size.sp, lineHeight = line.sp,
        letterSpacing = tracking.sp, fontFeatureSettings = features,
    )

/**
 * The web's type scale (1px = 1sp): hero numbers text-4xl semibold tabular,
 * page title text-2xl semibold tracking-tight, card title text-base semibold,
 * body text-base, secondary text-sm, captions text-xs, labels text-sm medium.
 */
@Composable
fun stTypography(): Typography {
    val f = notoSans()
    return remember(f) { typography(f) }
}

private fun typography(f: FontFamily) = with(f) { Typography(
    displayLarge = style(36, 40, FontWeight.SemiBold, features = "tnum"),
    displayMedium = style(36, 40, FontWeight.SemiBold, features = "tnum"),
    displaySmall = style(36, 40, FontWeight.SemiBold, features = "tnum"),
    headlineLarge = style(24, 32, FontWeight.SemiBold, -0.6),
    headlineMedium = style(24, 32, FontWeight.SemiBold, -0.6),
    headlineSmall = style(24, 32, FontWeight.SemiBold, -0.6),
    titleLarge = style(18, 28, FontWeight.SemiBold),
    titleMedium = style(16, 24, FontWeight.SemiBold),
    titleSmall = style(14, 20, FontWeight.SemiBold),
    bodyLarge = style(16, 24),
    bodyMedium = style(14, 20),
    bodySmall = style(12, 16),
    labelLarge = style(14, 20, FontWeight.Medium),
    labelMedium = style(12, 16, FontWeight.Medium),
    labelSmall = style(12, 16),
) }
