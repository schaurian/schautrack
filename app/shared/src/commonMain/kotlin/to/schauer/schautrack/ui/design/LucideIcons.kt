package to.schauer.schautrack.ui.design

import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.ui.theme.VectorInk

/**
 * Lucide icons (https://lucide.dev, ISC licence), the set the web uses: the SVG
 * path data transcribed by hand, circles and rects rewritten as paths, and
 * checked visually in the design gallery (not diffed against lucide-static). 24×24, 2px
 * round stroke; tint at the call site (Icon's tint / LocalContentColor). No icon
 * dependency. A lane that needs another icon asks the coordinator to add it here.
 */
object LucideIcons {
    val Check by lazy { icon("check", "M20 6 9 17l-5-5") }
    val X by lazy { icon("x", "M18 6 6 18", "m6 6 12 12") }
    val Plus by lazy { icon("plus", "M5 12h14", "M12 5v14") }
    val Minus by lazy { icon("minus", "M5 12h14") }
    val ListChecks by lazy { icon("list-checks", "m3 17 2 2 4-4", "m3 7 2 2 4-4", "M13 6h8", "M13 12h8", "M13 18h8") }
    val Bookmark by lazy { icon("bookmark", "m19 21-7-4-7 4V5a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2v16z") }
    // Direction icons mirror in a right-to-left layout (Previous day sits on the right there).
    val ChevronLeft by lazy { icon("chevron-left", "m15 18-6-6 6-6", autoMirror = true) }
    val ChevronRight by lazy { icon("chevron-right", "m9 18 6-6-6-6", autoMirror = true) }
    val ChevronDown by lazy { icon("chevron-down", "m6 9 6 6 6-6") }
    val ChevronUp by lazy { icon("chevron-up", "m18 15-6-6-6 6") }
    val ArrowLeft by lazy { icon("arrow-left", "m12 19-7-7 7-7", "M19 12H5", autoMirror = true) }
    val TriangleAlert by lazy {
        icon("triangle-alert", "m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3", "M12 9v4", "M12 17h.01")
    }
    val CircleAlert by lazy { icon("circle-alert", circle(12f, 12f, 10f), "M12 8v4", "M12 16h.01") }
    val CircleCheck by lazy { icon("circle-check", circle(12f, 12f, 10f), "m9 12 2 2 4-4") }
    val Info by lazy { icon("info", circle(12f, 12f, 10f), "M12 16v-4", "M12 8h.01") }
    val CalendarDays by lazy {
        icon(
            "calendar-days", "M8 2v4", "M16 2v4", rect(3f, 4f, 18f, 18f, 2f), "M3 10h18",
            "M8 14h.01", "M12 14h.01", "M16 14h.01", "M8 18h.01", "M12 18h.01", "M16 18h.01",
        )
    }
    val Target by lazy { icon("target", circle(12f, 12f, 10f), circle(12f, 12f, 6f), circle(12f, 12f, 2f)) }
    val Settings by lazy {
        icon(
            "settings",
            "M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z",
            circle(12f, 12f, 3f),
        )
    }
    val User by lazy { icon("user", "M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2", circle(12f, 7f, 4f)) }
    val Search by lazy { icon("search", circle(11f, 11f, 8f), "m21 21-4.3-4.3") }
    val Trash by lazy {
        icon(
            "trash-2", "M3 6h18", "M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6", "M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2",
            "M10 11v6", "M14 11v6",
        )
    }
    val Pencil by lazy {
        icon(
            "pencil",
            "M21.174 6.812a1 1 0 0 0-3.986-3.987L3.842 16.174a2 2 0 0 0-.5.83l-1.321 4.352a.5.5 0 0 0 .623.622l4.353-1.32a2 2 0 0 0 .83-.497z",
            "m15 5 4 4",
        )
    }
    val Ellipsis by lazy { icon("ellipsis", circle(12f, 12f, 1f), circle(19f, 12f, 1f), circle(5f, 12f, 1f)) }
    val LoaderCircle by lazy { icon("loader-circle", "M21 12a9 9 0 1 1-6.219-8.56") }
    val Inbox by lazy {
        icon(
            "inbox", "M22 12h-6l-2 3h-4l-2-3H2",
            "M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z",
        )
    }
    val Copy by lazy {
        icon("copy", rect(8f, 8f, 14f, 14f, 2f), "M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2")
    }
    val ExternalLink by lazy {
        icon("external-link", "M15 3h6v6", "M10 14 21 3", "M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6")
    }
    val LogOut by lazy { icon("log-out", "m16 17 5-5-5-5", "M21 12H9", "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4") }
    val ScanBarcode by lazy {
        icon(
            "scan-barcode", "M3 7V5a2 2 0 0 1 2-2h2", "M17 3h2a2 2 0 0 1 2 2v2", "M21 17v2a2 2 0 0 1-2 2h-2",
            "M7 21H5a2 2 0 0 1-2-2v-2", "M8 7v10", "M12 7v10", "M17 7v10",
        )
    }
    val Camera by lazy {
        icon(
            "camera",
            "M14.5 4h-5L7 7H4a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-3l-2.5-3z",
            circle(12f, 13f, 3f),
        )
    }
    val Star by lazy {
        icon(
            "star",
            "M11.525 2.295a.53.53 0 0 1 .95 0l2.31 4.679a2.123 2.123 0 0 0 1.595 1.16l5.166.756a.53.53 0 0 1 .294.904l-3.736 3.638a2.123 2.123 0 0 0-.611 1.878l.882 5.14a.53.53 0 0 1-.771.56l-4.618-2.428a2.122 2.122 0 0 0-1.973 0L6.396 21.01a.53.53 0 0 1-.77-.56l.881-5.139a2.122 2.122 0 0 0-.611-1.879L2.16 9.795a.53.53 0 0 1 .294-.906l5.165-.755a2.122 2.122 0 0 0 1.597-1.16z",
        )
    }
    val Clock by lazy { icon("clock", circle(12f, 12f, 10f), "M12 6v6l4 2") }
    val Lock by lazy { icon("lock", rect(3f, 11f, 18f, 11f, 2f), "M7 11V7a5 5 0 0 1 10 0v4") }
    /** Lucide `key-round` (ISC): the web's passkey sign-in icon. */
    val KeyRound by lazy {
        icon(
            "key-round",
            "M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z",
            circle(16.5f, 7.5f, 0.5f),
        )
    }
    val Link by lazy {
        icon(
            "link", "M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71",
            "M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71",
        )
    }
    val Sun by lazy {
        icon(
            "sun", circle(12f, 12f, 4f), "M12 2v2", "M12 20v2", "m4.93 4.93 1.41 1.41", "m17.66 17.66 1.41 1.41",
            "M2 12h2", "M20 12h2", "m6.34 17.66-1.41 1.41", "m19.07 4.93-1.41 1.41",
        )
    }
    /** Lucide `message-square-text` (lucide-react 1.65.0): the Describe method, as on the web. */
    val MessageSquareText by lazy {
        icon(
            "message-square-text",
            "M22 17a2 2 0 0 1-2 2H6.828a2 2 0 0 0-1.414.586l-2.202 2.202A.71.71 0 0 1 2 21.286V5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2z",
            "M7 11h10", "M7 15h6", "M7 7h8",
        )
    }
    /** Lucide `mic` (lucide-react 1.65.0): the dictation hint. */
    val Mic by lazy { icon("mic", "M12 19v3", "M19 10v2a7 7 0 0 1-14 0v-2", rect(9f, 2f, 6f, 13f, 3f)) }
    val Moon by lazy { icon("moon", "M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z") }
    val Monitor by lazy {
        icon("monitor", "M4 3h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2Z", "M8 21h8", "M12 17v4")
    }
    val Download by lazy { icon("download", "M12 15V3", "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4", "m7 10 5 5 5-5") }
    val Upload by lazy { icon("upload", "M12 3v12", "m17 8-5-5-5 5", "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4") }
    val WifiOff by lazy {
        icon(
            "wifi-off", "M12 20h.01", "M8.5 16.429a5 5 0 0 1 7 0", "M5 12.859a10 10 0 0 1 5.17-2.69",
            "M19 12.859a10 10 0 0 0-2.007-1.523", "M2 8.82a15 15 0 0 1 4.177-2.643", "M22 8.82a15 15 0 0 0-11.288-3.764",
            "m2 2 20 20",
        )
    }

    /** All icons by name, for the design gallery. */
    val all: List<Pair<String, ImageVector>>
        get() = listOf(
            "check" to Check, "x" to X, "plus" to Plus, "minus" to Minus, "chevron-left" to ChevronLeft,
            "chevron-right" to ChevronRight, "chevron-down" to ChevronDown, "chevron-up" to ChevronUp,
            "arrow-left" to ArrowLeft, "triangle-alert" to TriangleAlert, "circle-alert" to CircleAlert,
            "circle-check" to CircleCheck, "info" to Info, "calendar-days" to CalendarDays, "target" to Target,
            "settings" to Settings, "user" to User, "search" to Search, "trash" to Trash, "pencil" to Pencil,
            "ellipsis" to Ellipsis, "loader" to LoaderCircle, "inbox" to Inbox, "copy" to Copy,
            "external-link" to ExternalLink, "log-out" to LogOut, "scan-barcode" to ScanBarcode, "camera" to Camera,
            "star" to Star, "clock" to Clock, "lock" to Lock, "link" to Link, "sun" to Sun, "moon" to Moon,
            "download" to Download, "upload" to Upload, "wifi-off" to WifiOff, "list-checks" to ListChecks,
            "bookmark" to Bookmark, "message-square-text" to MessageSquareText, "mic" to Mic,
        )
}

/** SVG `<circle>` as path data. */
fun circle(cx: Float, cy: Float, r: Float): String =
    "M${cx - r} ${cy}a$r $r 0 1 0 ${2 * r} 0a$r $r 0 1 0 ${-2 * r} 0z"

/** SVG `<rect rx>` as path data. */
fun rect(x: Float, y: Float, w: Float, h: Float, rx: Float): String =
    "M${x + rx} ${y}h${w - 2 * rx}a$rx $rx 0 0 1 $rx ${rx}v${h - 2 * rx}a$rx $rx 0 0 1 ${-rx} ${rx}" +
        "h${-(w - 2 * rx)}a$rx $rx 0 0 1 ${-rx} ${-rx}v${-(h - 2 * rx)}a$rx $rx 0 0 1 $rx ${-rx}z"

fun icon(name: String, vararg paths: String, strokeWidth: Float = 2f, viewport: Float = 24f, autoMirror: Boolean = false): ImageVector {
    val b = ImageVector.Builder(
        name = name, defaultWidth = 24.dp, defaultHeight = 24.dp, viewportWidth = viewport, viewportHeight = viewport,
        autoMirror = autoMirror,
    )
    for (d in paths) {
        b.addPath(
            pathData = addPathNodes(d),
            stroke = SolidColor(VectorInk),
            strokeLineWidth = strokeWidth,
            strokeLineCap = StrokeCap.Round,
            strokeLineJoin = StrokeJoin.Round,
        )
    }
    return b.build()
}
