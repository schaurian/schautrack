package to.schauer.schautrack.ui.sharing

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.api.AuthApi
import to.schauer.schautrack.data.model.Me
import java.io.IOException
import java.net.URLEncoder

/** The project's repository: the web's AboutLinks fallback, and where Report issue files. */
const val REPO_URL = "https://github.com/schaurian/schautrack"

/** GitHub's new-issue form, as the server's release provider builds it (`{title}`, `{body}` substituted). */
const val NEW_ISSUE_TEMPLATE = "$REPO_URL/issues/new?title={title}&body={body}"

/** What the report carries about this install: the app build and the OS, nothing about the account. */
data class DeviceInfo(val appVersion: String, val androidRelease: String, val sdkInt: Int, val model: String)

/** The web's version label: release builds get a `v`, `dev` and `staging*` are shown as they are. */
fun displayVersion(v: String): String? = when {
    v.isBlank() -> null
    v == "dev" || v.startsWith("staging") -> v
    else -> "v$v"
}

/**
 * The prefilled issue body, the web's `buildIssueBody` for the app: the
 * server version, the app version and the OS in place of the browser and page.
 * It goes to a PUBLIC issue form, so it must never carry the account's email.
 */
fun reportIssueBody(me: Me, device: DeviceInfo): String = listOf(
    "**Version:** ${displayVersion(me.server.version) ?: "unknown"}",
    "**App:** Android app ${device.appVersion}",
    "**OS:** Android ${device.androidRelease} (API ${device.sdkInt}), ${device.model}",
    "",
    "**Describe the issue:**",
    "",
    "**Steps to reproduce:**",
    "",
).joinToString("\n")

/** encodeURIComponent: URLEncoder's form encoding with spaces as %20. */
private fun encode(s: String): String = URLEncoder.encode(s, Charsets.UTF_8).replace("+", "%20")

/** The web's `buildNewIssueUrl(template, '', body)`. */
fun reportIssueUrl(me: Me, device: DeviceInfo, template: String = NEW_ISSUE_TEMPLATE): String =
    template.replace("{title}", encode("")).replace("{body}", encode(reportIssueBody(me, device)))

data class HelpState(
    /** Privacy, Terms and Imprint exist only when the instance enables its legal pages. */
    val legalEnabled: Boolean = false,
)

/** Settings → Help & about: only the legal-pages flag is loaded; versions come from `me` and the build. */
class HelpViewModel(private val auth: AuthApi) : ViewModel() {
    private val _state = MutableStateFlow(HelpState())
    val state: StateFlow<HelpState> = _state.asStateFlow()

    init {
        viewModelScope.launch {
            try {
                _state.value = HelpState(legalEnabled = auth.registrationInfo().legalEnabled)
            } catch (_: IOException) {
                // No legal links then; the rest of the section does not depend on it.
            }
        }
    }
}
