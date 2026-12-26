package to.schauer.schautrack.data

/**
 * The oldest server release the native app works with: the first one that
 * serves the parity v1 contract (/days, /events, the /me goals, link and plan
 * writes). Older servers get the "server too old" screen (A3). Set to the
 * release after v2.9.1, the latest tag when this was written; bump it if the
 * parity server work ships under a later version.
 */
const val MIN_SERVER_VERSION = "2.9.2"

/**
 * The first server release that estimates a meal described in words (an
 * `ai/estimate` without `image`, PR #938): v2.11.4 answers that with a 400
 * "Invalid image data". The app hides Describe below it; a version that does
 * not parse (a dev or `sha-…` staging build) is let through, as with
 * [MIN_SERVER_VERSION]. 2.12.0 is what `scripts/next-version.sh` predicts
 * after v2.11.4; bump it if the feature ships under a later version.
 */
const val DESCRIBE_SERVER_VERSION = "2.12.0"
