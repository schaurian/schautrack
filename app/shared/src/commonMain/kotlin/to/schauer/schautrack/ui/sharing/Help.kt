package to.schauer.schautrack.ui.sharing

import to.schauer.schautrack.AppConfig

import to.schauer.schautrack.data.model.Me

/** The project's repository: the web's AboutLinks fallback, and where Report issue files. */
const val REPO_URL = "https://github.com/schaurian/schautrack"

/**
 * The project's privacy policy (schautrack.com, served from gh-pages): the apps'
 * policy that Google Play and the App Store require inside the app. It covers the
 * apps on any server; a server's own data is its operator's (said on that page).
 */
const val PRIVACY_POLICY_URL = "https://schautrack.com/privacy"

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
    "**App:** ${AppConfig.platformName} app ${device.appVersion}",
    if (AppConfig.platformName == "Android") "**OS:** Android ${device.androidRelease} (API ${device.sdkInt}), ${device.model}"
    else "**OS:** ${AppConfig.platformName} ${device.androidRelease}, ${device.model}",
    "",
    "**Describe the issue:**",
    "",
    "**Steps to reproduce:**",
    "",
).joinToString("\n")

/** encodeURIComponent: URLEncoder's form encoding with spaces as %20. */
private fun encode(s: String): String = to.schauer.schautrack.platform.formUrlEncode(s).replace("+", "%20")

/** The web's `buildNewIssueUrl(template, '', body)`. */
fun reportIssueUrl(me: Me, device: DeviceInfo, template: String = NEW_ISSUE_TEMPLATE): String =
    template.replace("{title}", encode("")).replace("{body}", encode(reportIssueBody(me, device)))
