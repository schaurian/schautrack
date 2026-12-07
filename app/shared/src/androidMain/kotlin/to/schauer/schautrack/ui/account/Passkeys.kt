package to.schauer.schautrack.ui.account

import android.content.Context
import android.os.Build
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential

/**
 * Passkeys through Credential Manager, without Google Play services (the
 * F-Droid listing forbids GMS), so only Android 14+ has a provider
 * (Decided question 11). Below API 34 the passkey options are hidden.
 */
object Passkeys {
    fun supported(sdkInt: Int = Build.VERSION.SDK_INT): Boolean = sdkInt >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE

    /** Registers a new passkey; returns the registration response JSON for `passkeys/register/finish`. */
    suspend fun create(context: Context, creationJson: String): String {
        val r = CredentialManager.create(context).createCredential(context, CreatePublicKeyCredentialRequest(creationJson))
        return (r as CreatePublicKeyCredentialResponse).registrationResponseJson
    }

    /** Signs a WebAuthn challenge; returns the assertion JSON for the `finish` call. */
    suspend fun get(context: Context, requestJson: String): String {
        val r = CredentialManager.create(context).getCredential(context, GetCredentialRequest(listOf(GetPublicKeyCredentialOption(requestJson))))
        return (r.credential as PublicKeyCredential).authenticationResponseJson
    }
}
