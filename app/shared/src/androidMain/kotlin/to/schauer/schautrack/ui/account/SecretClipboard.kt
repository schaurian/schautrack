package to.schauer.schautrack.ui.account

import to.schauer.schautrack.platform.CLIPBOARD_CLEAR_MS

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch


/** The clipboard operations [SecretClipboard] needs. */
interface ClipboardPort {
    fun set(text: String, label: String)

    /** The current clip's label, or null when the platform will not say (Android 10+ while the app has no focus). */
    fun currentLabel(): String?
    fun clear()
}

/**
 * Copies a secret (an API token, a TOTP seed, backup codes) and wipes it
 * [clearAfterMs] later (plan L7). The wipe runs in [scope], an app-wide scope,
 * so closing the sheet does not cancel it. It clears only the app's own clip:
 * when the clipboard reads as something else (seen at the wipe or while the
 * app had focus), the user's later copy is left alone. When the platform hides
 * the clip and no replacement was seen, the secret is assumed still there and
 * is cleared.
 */
class SecretClipboard(
    private val port: ClipboardPort,
    private val scope: CoroutineScope,
    private val clearAfterMs: Long = CLIPBOARD_CLEAR_MS,
) {
    private var job: Job? = null
    private var ours: String? = null
    private var replaced = false
    private var seq = 0L

    fun copy(text: String) {
        val label = "schautrack-secret-${++seq}"
        ours = label
        replaced = false
        port.set(text, label)
        job?.cancel()
        job = scope.launch {
            delay(clearAfterMs)
            wipe()
        }
    }

    /** The primary clip changed (the platform reports this while the app has focus). */
    fun onClipChanged() {
        val label = port.currentLabel()
        if (ours != null && label != null && label != ours) replaced = true
    }

    private fun wipe() {
        val mine = ours ?: return
        val label = port.currentLabel()
        val stillOurs = if (label != null) label == mine else !replaced
        if (stillOurs) port.clear()
        ours = null
    }

    companion object {
        @Volatile private var shared: SecretClipboard? = null

        /** The process-wide instance on the application context, wiping from an app-scoped coroutine. */
        fun get(context: Context): SecretClipboard = shared ?: synchronized(this) {
            shared ?: run {
                val cm = context.applicationContext.getSystemService(ClipboardManager::class.java)
                val secret = SecretClipboard(AndroidClipboard(cm), CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate))
                cm?.addPrimaryClipChangedListener { secret.onClipChanged() }
                secret.also { shared = it }
            }
        }
    }
}

private class AndroidClipboard(private val cm: ClipboardManager?) : ClipboardPort {
    override fun set(text: String, label: String) {
        val clip = ClipData.newPlainText(label, text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
        }
        cm?.setPrimaryClip(clip)
    }

    override fun currentLabel(): String? = runCatching { cm?.primaryClipDescription?.label?.toString() }.getOrNull()

    override fun clear() {
        val cm = cm ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) cm.clearPrimaryClip() else cm.setPrimaryClip(ClipData.newPlainText("", ""))
    }
}
