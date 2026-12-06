package to.schauer.schautrack.data.auth

import okio.ByteString.Companion.encodeUtf8
import okio.ByteString.Companion.toByteString
import java.security.SecureRandom

/**
 * PKCE (RFC 7636) for the OIDC app handoff: the app keeps [verifier], sends
 * [challenge] (S256) with the login URL, and proves possession at the code
 * exchange. An intercepted `<applicationId>:/oidc-done?code=` redirect is
 * useless without the verifier.
 */
class Pkce private constructor(val verifier: String) {
    val challenge: String get() = challengeOf(verifier)

    companion object {
        private val UNRESERVED = Regex("^[A-Za-z0-9._~-]{43,128}$")

        /** 32 random bytes, base64url without padding: 43 characters from the unreserved set. */
        fun generate(random: SecureRandom = SecureRandom()): Pkce {
            val bytes = ByteArray(32).also(random::nextBytes)
            return Pkce(bytes.toByteString().base64Url().trimEnd('='))
        }

        /** Restores a verifier kept across process death (SavedStateHandle). */
        fun of(verifier: String): Pkce {
            require(isValidVerifier(verifier)) { "not a PKCE verifier" }
            return Pkce(verifier)
        }

        fun isValidVerifier(v: String): Boolean = UNRESERVED.matches(v)

        /** `BASE64URL(SHA256(ASCII(verifier)))` without padding — the S256 method. */
        fun challengeOf(verifier: String): String = verifier.encodeUtf8().sha256().base64Url().trimEnd('=')
    }
}
