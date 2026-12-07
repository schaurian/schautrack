package to.schauer.schautrack.data.auth

import to.schauer.schautrack.data.sys.secureRandomBytes
import to.schauer.schautrack.data.sys.sha256
import kotlin.io.encoding.Base64

/**
 * PKCE (RFC 7636) for the OIDC app handoff: the app keeps [verifier], sends
 * [challenge] (S256) with the login URL, and proves possession at the code
 * exchange. An intercepted `<applicationId>:/oidc-done?code=` redirect is
 * useless without the verifier.
 *
 * [state] (RFC 6749 §10.12) is sent with the login URL too and comes back on
 * every redirect. A redirect without it is not the answer to this attempt (any
 * app or page can fire a look-alike `oidc-done` intent), so it is ignored and
 * the verifier is kept for the real one (review finding 22).
 */
class Pkce private constructor(val verifier: String, val state: String) {
    val challenge: String get() = challengeOf(verifier)

    companion object {
        private val UNRESERVED = Regex("^[A-Za-z0-9._~-]{43,128}$")

        /** 32 random bytes, base64url without padding: 43 characters from the unreserved set. */
        fun generate(random: (Int) -> ByteArray = ::secureRandomBytes): Pkce = Pkce(b64url(random(32)), newState(random))

        /** 16 random bytes, base64url without padding: 22 characters, what the server requires at least. */
        fun newState(random: (Int) -> ByteArray = ::secureRandomBytes): String = b64url(random(16))

        /** Restores a verifier kept across process death (SavedStateHandle). */
        fun of(verifier: String, state: String = newState()): Pkce {
            require(isValidVerifier(verifier)) { "not a PKCE verifier" }
            return Pkce(verifier, state)
        }

        fun isValidVerifier(v: String): Boolean = UNRESERVED.matches(v)

        /** `BASE64URL(SHA256(ASCII(verifier)))` without padding — the S256 method. */
        fun challengeOf(verifier: String): String = b64url(sha256(verifier.encodeToByteArray()))

        private fun b64url(bytes: ByteArray): String =
            Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT).encode(bytes)
    }
}
