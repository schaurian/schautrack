package to.schauer.schautrack.ui.addfood

import kotlin.concurrent.atomics.AtomicReference

/** 8–13 digits, the web's manual-entry rule (`errorInvalidBarcode`). */
fun isValidBarcode(code: String): Boolean = code.length in 8..13 && code.all { it in '0'..'9' }

/**
 * The scanner's "first stable code": a value counts once it was read in two
 * frames in a row, and then fires once. [reset] arms it again ("Scan another").
 */
class BarcodeDebouncer {
    private data class State(val last: String? = null, val fired: Boolean = false)

    // One atomic state: frames arrive on the camera's analysis thread, "Scan another" on the main one.
    private val state = AtomicReference(State())

    /** Returns the code to look up, or null. */
    fun offer(code: String?): String? {
        while (true) {
            val cur = state.load()
            val (next, out) = when {
                cur.fired -> return null
                code == null -> State(null, false) to null
                code == cur.last -> State(code, true) to code
                else -> State(code, false) to null
            }
            if (state.compareAndSet(cur, next)) return out
        }
    }

    fun reset() {
        state.store(State())
    }
}
