package to.schauer.schautrack.data.api

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.MePatch

/**
 * One session's [MeApi], ordered: an older `me` never replaces a newer one.
 *
 * `GET /me` (the shell's refresh, Today's refetch on `settings-change`, Plan's after
 * apply-budget) and the `PATCH /me` echoes run concurrently and answer in any order.
 * Each caller hands what it got to the shell's `me` the moment it arrives, so a slow
 * GET that started before a save could land after the save's echo and put the old
 * goal back on screen until the next resync.
 *
 * A PATCH echo is the newest state as of its arrival: the server applied the
 * change before answering. A GET is only as new as its start: when an echo or another
 * GET that started later has already arrived, its answer is stale, and [me] returns the
 * newest one instead. Everything this returns is therefore at least as new as anything
 * it returned before.
 */
class OrderedMeApi(private val inner: MeApi) : MeApi {
    private val lock = Mutex()
    private var clock = 0L
    private var newest: Me? = null
    private var newestAt = 0L

    override suspend fun me(): Me {
        val started = lock.withLock { ++clock }
        val got = inner.me()
        return lock.withLock {
            val known = newest
            if (known != null && newestAt > started) {
                known
            } else {
                newest = got
                newestAt = started
                got
            }
        }
    }

    override suspend fun patch(p: MePatch): Me {
        val echo = inner.patch(p)
        lock.withLock {
            newest = echo
            newestAt = ++clock
        }
        return echo
    }
}
