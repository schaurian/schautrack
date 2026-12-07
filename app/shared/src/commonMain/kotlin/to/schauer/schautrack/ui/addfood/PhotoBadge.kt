package to.schauer.schautrack.ui.addfood

import to.schauer.schautrack.data.model.AiUsage

/** The Photo tile's badge, as the web's: today's remaining estimates while a daily limit applies, else none. */
fun photoBadgeCount(ai: AiUsage): Int? =
    if (ai.dailyLimit != null && ai.dailyLimit > 0) (ai.remaining ?: (ai.dailyLimit - ai.usedToday).coerceAtLeast(0)) else null
