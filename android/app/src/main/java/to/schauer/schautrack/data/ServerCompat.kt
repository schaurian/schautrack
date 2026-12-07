package to.schauer.schautrack.data

/**
 * The oldest server release the native app works with: the first one that
 * serves the parity v1 contract (/days, /events, the /me goals, link and plan
 * writes). Older servers get the "server too old" screen (A3). Set to the
 * release after v2.9.1, the latest tag when this was written; bump it if the
 * parity server work ships under a later version.
 */
const val MIN_SERVER_VERSION = "2.9.2"
