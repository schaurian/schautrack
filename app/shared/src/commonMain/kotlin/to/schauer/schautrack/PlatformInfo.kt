package to.schauer.schautrack

/** Whether the platform lets the app talk plain HTTP to [url]'s host (Android's network security config; iOS's ATS). */
expect fun cleartextAllowed(url: String): Boolean

/** The name the app's token gets on the server (Account → API tokens). */
expect fun tokenName(): String
