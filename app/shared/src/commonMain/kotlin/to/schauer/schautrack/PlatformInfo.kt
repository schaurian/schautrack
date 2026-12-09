package to.schauer.schautrack

/** Whether the platform lets the app talk plain HTTP to [url]'s host (Android's network security config; iOS's ATS). */
expect fun cleartextAllowed(url: String): Boolean

/** The name the app's token gets on the server (Account → API tokens). */
expect fun tokenName(): String

/**
 * "Android app (2026-12-09)": which app, and the day it signed in (review r1 P3).
 * Never the device model: an emulator showed up as "Google sdk_gphone6…", and
 * a model name says more about the user's hardware than a token list needs.
 */
fun appTokenName(app: String, signedIn: kotlinx.datetime.LocalDate): String = "$app ($signedIn)"
