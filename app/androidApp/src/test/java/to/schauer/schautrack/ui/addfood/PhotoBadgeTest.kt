package to.schauer.schautrack.ui.addfood

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import to.schauer.schautrack.data.model.AiUsage

/** Design parity: the web's Photo tile carries today's remaining estimates while a daily limit applies. */
class PhotoBadgeTest {
    @Test
    fun theBadgeShowsTheRemainingEstimatesOnlyUnderADailyLimit() {
        assertEquals(10, photoBadgeCount(AiUsage(usedToday = 0, dailyLimit = 10, remaining = 10)))
        assertEquals(0, photoBadgeCount(AiUsage(usedToday = 10, dailyLimit = 10, remaining = 0)))
        assertEquals(7, photoBadgeCount(AiUsage(usedToday = 3, dailyLimit = 10, remaining = null)))
        assertNull(photoBadgeCount(AiUsage(usedToday = 4, dailyLimit = null, remaining = null)))
        assertNull(photoBadgeCount(AiUsage(usedToday = 0, dailyLimit = 0, remaining = null)))
    }
}
