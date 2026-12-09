package to.schauer.schautrack.platform

/** The languages the app's strings come in (the web's locale catalogue). */
val APP_LANGUAGES = setOf("en", "de", "es", "fr", "it", "nl", "pl", "pt")

/**
 * The locale numbers and dates are formatted in, for a UI locale [tag]: its
 * language only, and English when the app has no strings in that language.
 * So an English UI on a German-region device reads "73.2 kg" and
 * "Dec 9, 2026", never "73,2 kg" and "9. Dec 2026", the same as the web,
 * which formats by its i18n language. Thousands separators come with the
 * language too.
 */
fun formatLanguage(tag: String?): String {
    val lang = tag?.substringBefore('-')?.substringBefore('_')?.lowercase()
    return if (lang != null && lang in APP_LANGUAGES) lang else "en"
}

/** The UI's locale tag as the platform resolves it (may carry a region, e.g. "en-DE"). */
expect fun uiLocaleTag(): String

/** [formatLanguage] of the UI locale: what every number and date formatter uses. */
fun formatLocaleTag(): String = formatLanguage(uiLocaleTag())
