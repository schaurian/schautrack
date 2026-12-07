package to.schauer.schautrack.platform

import android.app.Activity
import android.os.Build
import androidx.credentials.CredentialManager
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.GetCredentialCancellationException
import to.schauer.schautrack.AppConfig
import to.schauer.schautrack.data.KeyedSessionStore
import to.schauer.schautrack.data.PrefsSessionStore
import to.schauer.schautrack.data.sys.AndroidPrefsStore
import to.schauer.schautrack.data.sys.KeyValueStore
import to.schauer.schautrack.ui.account.SecretClipboard
import to.schauer.schautrack.ui.sharing.DeviceInfo
import to.schauer.schautrack.ui.shell.AppLanguage
import to.schauer.schautrack.ui.shell.openInBrowser

/** The Android [Platform]: the activity's Custom Tabs, Credential Manager, clipboard and per-app language. */
class AndroidPlatform(private val activity: Activity) : Platform {
    override val sessionStore: KeyedSessionStore by lazy { PrefsSessionStore(activity) }
    override val prefs: KeyValueStore by lazy { AndroidPrefsStore(activity) }

    override fun openInBrowser(url: String) = openInBrowser(activity, url)

    override suspend fun passkeyGet(requestJson: String): String {
        val result = try {
            CredentialManager.create(activity).getCredential(activity, GetCredentialRequest(listOf(GetPublicKeyCredentialOption(requestJson))))
        } catch (_: GetCredentialCancellationException) {
            throw PasskeyCancelledException()
        }
        val credential = result.credential as? PublicKeyCredential ?: error("not a passkey credential")
        return credential.authenticationResponseJson
    }

    override suspend fun passkeyCreate(creationJson: String): String {
        val r = CredentialManager.create(activity).createCredential(activity, CreatePublicKeyCredentialRequest(creationJson))
        return (r as CreatePublicKeyCredentialResponse).registrationResponseJson
    }

    override fun copySecret(text: String) = SecretClipboard.get(activity).copy(text)

    override fun applyLanguage(code: String?) {
        AppLanguage.apply(activity, sessionStore, code)
    }

    override fun deviceInfo(): DeviceInfo =
        DeviceInfo(AppConfig.versionName, Build.VERSION.RELEASE.orEmpty(), Build.VERSION.SDK_INT, "${Build.MANUFACTURER} ${Build.MODEL}")
}
