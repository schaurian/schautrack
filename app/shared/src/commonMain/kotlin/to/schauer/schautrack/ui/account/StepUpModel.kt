package to.schauer.schautrack.ui.account

import to.schauer.schautrack.data.http.SessionExpired
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.LoginStep
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.auth.Pkce
import to.schauer.schautrack.data.http.StepUpMethod
import to.schauer.schautrack.data.http.StepUpRequired
import to.schauer.schautrack.data.model.OidcPurpose
import to.schauer.schautrack.data.model.OidcProvider
import to.schauer.schautrack.ui.shell.OidcRedirect

/** Which parts of "Confirm it's you" to show for one step-up 403. */
data class StepUpForm(
    val password: Boolean,
    val totp: Boolean,
    val passkey: Boolean,
    val oidc: Boolean,
) {
    val noMethods: Boolean get() = !password && !passkey && !oidc

    companion object {
        /**
         * The server's methods, minus what this device cannot do: a passkey
         * needs Android 14+, SSO needs a configured provider ([oidc] from
         * `/api/auth/info`). TOTP rides with the password form.
         */
        fun of(required: StepUpRequired, sdkInt: Int, oidc: OidcProvider?): StepUpForm {
            val pw = StepUpMethod.Password in required.methods
            return StepUpForm(
                password = pw,
                totp = pw && required.totpRequired,
                passkey = StepUpMethod.Passkey in required.methods && to.schauer.schautrack.ui.login.passkeySupported(sdkInt),
                oidc = StepUpMethod.Oidc in required.methods && oidc != null,
            )
        }
    }
}

enum class StepUpBusy { Password, Passkey, Oidc }

data class StepUpState(
    val form: StepUpForm,
    val provider: OidcProvider? = null,
    val busy: StepUpBusy? = null,
    /** The server's message, or null with [failed] for the generic copy. */
    val error: String? = null,
    val failed: Boolean = false,
    /** Confirmed: the sheet closes and the caller retries once. */
    val done: Boolean = false,
    /** The session ended under the sheet (or the attempts ran out): the sheet closes and re-auth starts. */
    val sessionExpired: Boolean = false,
)

/**
 * Where a started SSO step-up keeps its PKCE verifier and state while the Custom Tab is
 * open: the nav's saved state ([to.schauer.schautrack.ui.shell.NavState.keep], mirrored
 * into a SavedStateHandle), so the system killing the app behind the tab does not lose
 * the one secret that redeems the code coming back. [load] reads it, [save] writes or
 * (null) forgets it.
 */
class StepUpSsoSlot(val load: () -> String?, val save: (String?) -> Unit) {
    companion object {
        /** A slot that lives only as long as the model (tests, previews). */
        fun inMemory(): StepUpSsoSlot {
            var v: String? = null
            return StepUpSsoSlot({ v }, { v = it })
        }

        internal fun encode(p: Pkce) = "${p.verifier} ${p.state}"

        internal fun decode(s: String?): Pkce? {
            val (verifier, state) = s?.split(' ')?.takeIf { it.size == 2 } ?: return null
            return runCatching { Pkce.of(verifier, state) }.getOrNull()
        }
    }
}

/**
 * The step-up sheet's logic (L7): password (+TOTP) via `POST
 * /api/auth/step-up`, a passkey via Credential Manager, or SSO via the B4
 * handoff with `purpose=step-up`. Typed secrets are never stored; the SSO
 * handoff's verifier is kept in [sso] until its redirect is redeemed.
 */
class StepUpModel(
    private val apis: Apis,
    private val required: StepUpRequired,
    private val scope: CoroutineScope,
    private val sdkInt: Int,
    private val sso: StepUpSsoSlot = StepUpSsoSlot.inMemory(),
) {
    private val _state = MutableStateFlow(StepUpState(StepUpForm.of(required, sdkInt, null)))
    val state: StateFlow<StepUpState> = _state.asStateFlow()

    /** A handoff started before the activity (or the process) was recreated is picked up again. */
    private var pkce: Pkce? = StepUpSsoSlot.decode(sso.load())

    /** An SSO handoff was started and its redirect has not come back yet. */
    val awaitingOidc: Boolean get() = pkce != null

    init {
        if (StepUpMethod.Oidc in required.methods) {
            scope.launch {
                val info = runCatching { apis.auth.authInfo() }.getOrNull()
                _state.update { it.copy(provider = info?.oidc, form = StepUpForm.of(required, sdkInt, info?.oidc)) }
            }
        }
    }

    private fun attempt(busy: StepUpBusy, op: suspend () -> Unit) {
        if (_state.value.busy != null) return
        _state.update { it.copy(busy = busy, error = null, failed = false) }
        scope.launch {
            try {
                op()
                _state.update { it.copy(busy = null, done = true) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: SessionExpired) {
                // No password can fix this; showing it as "That didn't match" left the user stuck.
                _state.update { it.copy(busy = null, sessionExpired = true) }
            } catch (e: ApiException) {
                _state.update { it.copy(busy = null, error = e.message?.takeIf { m -> m.isNotBlank() }, failed = true) }
            } catch (e: Exception) {
                _state.update { it.copy(busy = null, error = null, failed = true) }
            }
        }
    }

    fun password(password: String, totp: String?) {
        if (password.isEmpty()) return
        attempt(StepUpBusy.Password) {
            apis.stepUp.password(password, totp?.takeIf { _state.value.form.totp })
        }
    }

    /** [sign] runs Credential Manager on the begin options and returns the assertion JSON. */
    fun passkey(sign: suspend (String) -> String) = attempt(StepUpBusy.Passkey) {
        val options = apis.stepUp.passkeyBegin()
        apis.stepUp.passkeyFinish(sign(options))
    }

    /** Starts SSO step-up; returns the Custom Tab URL to open. */
    fun oidcUrl(redirectUri: String): String {
        val p = Pkce.generate().also { pkce = it }
        sso.save(StepUpSsoSlot.encode(p))
        _state.update { it.copy(busy = StepUpBusy.Oidc, error = null, failed = false) }
        return apis.auth.oidcStartUrl(p.challenge, p.state, OidcPurpose.StepUp, redirectUri).toString()
    }

    /** The handoff came back: redeem the code on this session, once. A redirect with another state (forged) is ignored. */
    fun oidcRedirect(r: OidcRedirect) {
        val p = pkce ?: return
        if (r.state != p.state) return
        pkce = null
        sso.save(null)
        val code = r.code
        if (code == null) {
            _state.update { it.copy(busy = null, failed = true, error = null) }
            return
        }
        _state.update { it.copy(busy = null) }
        attempt(StepUpBusy.Oidc) {
            val step = apis.auth.oidcExchange(code, p.verifier, p.state)
            if (step != LoginStep.SignedIn) throw ApiException(400, null, (step as? LoginStep.Failed)?.message.orEmpty())
        }
    }

    /** The user came back from the Custom Tab without a redirect. */
    fun oidcAbandoned() {
        // The verifier stays: a redirect that lands after the resume still redeems.
        if (_state.value.busy == StepUpBusy.Oidc) _state.update { it.copy(busy = null) }
    }
}
