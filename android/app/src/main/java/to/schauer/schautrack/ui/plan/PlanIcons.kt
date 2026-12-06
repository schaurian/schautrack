package to.schauer.schautrack.ui.plan

import to.schauer.schautrack.ui.design.circle
import to.schauer.schautrack.ui.design.icon
import to.schauer.schautrack.ui.design.rect

/** Lucide icons (ISC) only the Plan screens use, drawn with the design set's own path helper. */
internal object PlanIcons {
    val ChartLine by lazy { icon("chart-line", "M3 3v16a2 2 0 0 0 2 2h16", "m19 9-5 5-4-4-3 3") }
    val ArrowRight by lazy { icon("arrow-right", "M5 12h14", "m12 5 7 7-7 7") }
    val Circle by lazy { icon("circle", circle(12f, 12f, 10f)) }
    val ClipboardList by lazy {
        icon(
            "clipboard-list", rect(8f, 2f, 8f, 4f, 1f),
            "M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2",
            "M12 11h4", "M12 16h4", "M8 11h.01", "M8 16h.01",
        )
    }
}
