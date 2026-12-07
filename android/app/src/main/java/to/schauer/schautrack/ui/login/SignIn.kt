package to.schauer.schautrack.ui.login

import android.os.Build
import androidx.annotation.StringRes
import to.schauer.schautrack.R
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.AuthClient
import to.schauer.schautrack.data.Session
import to.schauer.schautrack.data.SessionStore
import to.schauer.schautrack.data.api.AuthApi
import to.schauer.schautrack.data.api.MeApi

/**
 * The last step of every sign-in method (password, passkey, SSO, verify email
 * after register): mint a token on the client that signed in, check it
 * against `GET /api/v1/me`, save the session. Minting always happens on that
 * same client, so a re-auth's revoke-before-mint wrapper is never skipped.
 */
class SignInFinisher(
    private val store: SessionStore,
    private val apiFactory: (baseUrl: String, token: String) -> MeApi,
    private val tokenName: String,
) {
    suspend fun finish(auth: AuthApi, server: String): Session {
        val minted = auth.mintToken(tokenName)
        val me = try {
            apiFactory(server, minted.token).me()
        } catch (e: ApiException) {
            if (e.status == 404) throw ApiException(404, null, AuthClient.OLD_SERVER)
            throw e
        }
        val session = Session(
            serverUrl = server,
            token = minted.token,
            tokenId = minted.id,
            email = me.user.email,
            sessionCookie = auth.sessionCookie(),
        )
        store.save(session)
        return session
    }
}

/** Passkeys go through Credential Manager without Play services, which needs Android 14 (Decided question 11). */
fun passkeySupported(sdkInt: Int = Build.VERSION.SDK_INT): Boolean = sdkInt >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE

/** Whether the login screen offers "Sign in with passkey". */
fun showPasskeyButton(passkeysEnabled: Boolean, sdkInt: Int = Build.VERSION.SDK_INT): Boolean =
    passkeysEnabled && passkeySupported(sdkInt)

/**
 * The web's copy for an OIDC failure code (`/login?error=<code>`, or the
 * handoff redirect's `error`): `auth:oidc.login.<code>`, generic otherwise.
 */
@StringRes
fun oidcErrorText(code: String?): Int = when (code) {
    "create_failed" -> R.string.auth__oidc_login_create_failed
    "exchange_failed", "invalid_code" -> R.string.auth__oidc_login_exchange_failed
    "internal" -> R.string.auth__oidc_login_internal
    "invalid_claims" -> R.string.auth__oidc_login_invalid_claims
    "invalid_nonce" -> R.string.auth__oidc_login_invalid_nonce
    "invalid_state" -> R.string.auth__oidc_login_invalid_state
    "link_failed" -> R.string.auth__oidc_login_link_failed
    "no_email" -> R.string.auth__oidc_login_no_email
    "no_id_token" -> R.string.auth__oidc_login_no_id_token
    "oidc_account_mismatch" -> R.string.reauth_other_account
    "registration_disabled" -> R.string.auth__oidc_login_registration_disabled
    "verification_failed" -> R.string.auth__oidc_login_verification_failed
    else -> R.string.auth__oidc_login_generic
}
