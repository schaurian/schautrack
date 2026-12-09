package to.schauer.schautrack.ui.auth

import to.schauer.schautrack.resources.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import to.schauer.schautrack.data.Session
import to.schauer.schautrack.data.model.RegisterResult
import to.schauer.schautrack.data.model.RegisterStep
import to.schauer.schautrack.data.model.RegistrationInfo
import to.schauer.schautrack.data.model.Reset2faResult
import to.schauer.schautrack.data.model.Reset2faStep
import to.schauer.schautrack.data.model.ResendResult
import to.schauer.schautrack.data.model.ResetResult
import to.schauer.schautrack.fakes.FakeAuthApi
import to.schauer.schautrack.ui.shell.AuthScreen

@OptIn(ExperimentalCoroutinesApi::class)
class AuthFlowViewModelTest {
    private val dispatcher = UnconfinedTestDispatcher()
    private val session = Session("https://track.example.org", "stk_x", 9, "new@example.org", null)
    private val finished = mutableListOf<Any>()

    @Before fun setUp() = Dispatchers.setMain(dispatcher)
    @After fun tearDown() = Dispatchers.resetMain()

    private fun vm(auth: FakeAuthApi, start: AuthScreen, invite: String? = null) = AuthFlowViewModel(
        auth = auth, server = "https://track.example.org", start = start, timezone = "Europe/Berlin", invite = invite,
        prefillEmail = "", finish = { a -> finished += a; session },
    )

    private fun AuthFlowViewModel.fillCredentials() = editRegister {
        it.copy(email = "new@example.org", password = "Secret-password-1", confirm = "Secret-password-1")
    }

    /** Plan L6 test 4: consent shows only with legal pages; a required invite blocks Continue with the web's hint. */
    @Test
    fun `register hides consent without legal pages and blocks continue without a required invite`() {
        val auth = FakeAuthApi().apply { registrationInfo = RegistrationInfo(registrationEnabled = true, inviteRequired = true, legalEnabled = false) }
        val vm = vm(auth, AuthScreen.Register)
        vm.fillCredentials()
        val r = vm.state.value.register
        assertEquals(RegisterPhase.Credentials, r.phase)
        assertFalse(r.legalEnabled)
        assertTrue(r.inviteRequired)
        assertFalse(r.canContinue)

        vm.submitRegister()
        assertEquals(Res.string.auth__registerflow_hint, vm.state.value.error?.res)
        assertTrue(auth.calls("register").isEmpty())

        vm.editRegister { it.copy(invite = "INV1") }
        assertTrue(vm.state.value.register.canContinue)
    }

    @Test
    fun `register with legal pages needs both consents and sends them`() {
        val auth = FakeAuthApi().apply {
            registrationInfo = RegistrationInfo(registrationEnabled = true, inviteRequired = false, legalEnabled = true)
            registerResults.add(RegisterResult.NeedCaptcha("two plus two?", null))
            registerResults.add(RegisterResult.NeedVerification)
        }
        val vm = vm(auth, AuthScreen.Register)
        vm.fillCredentials()
        assertFalse(vm.state.value.register.canContinue)
        vm.editRegister { it.copy(legalAccepted = true, healthConsent = true) }
        vm.submitRegister()
        val creds = auth.calls("register")[0].args[0] as RegisterStep.Credentials
        assertEquals("Europe/Berlin", creds.timezone)
        assertTrue(creds.legalAccepted && creds.healthConsent)
        assertNull(creds.inviteCode)
        assertEquals(RegisterPhase.Captcha, vm.state.value.register.phase)
        assertEquals("two plus two?", vm.state.value.register.captchaQuestion)

        vm.editRegister { it.copy(captcha = "4") }
        vm.submitRegister()
        assertEquals(RegisterStep.CaptchaAnswer("4"), auth.calls("register")[1].args[0])
        assertEquals(AuthScreen.VerifyEmail, vm.state.value.screen)
    }

    @Test
    fun `an invite link prefills the code and registration off shows the notice`() {
        val vm = vm(FakeAuthApi(), AuthScreen.Register, invite = "CODE42")
        assertEquals("CODE42", vm.state.value.register.invite)
        val off = vm(FakeAuthApi().apply { registrationInfo = RegistrationInfo(registrationEnabled = false) }, AuthScreen.Register)
        assertEquals(RegisterPhase.Disabled, off.state.value.register.phase)
    }

    @Test
    fun `verify email signs in on the same client`() {
        val auth = FakeAuthApi()
        val vm = vm(auth, AuthScreen.VerifyEmail)
        vm.editVerify { it.copy(code = "123456") }
        vm.submitVerify()
        assertEquals(listOf(auth), finished)
        assertEquals(AuthExit.SignedIn(session), vm.state.value.exit)
    }

    /** Plan L6 test 5: the resend cooldown counts down from the server's value, then Resend comes back. */
    @Test
    fun `resend cooldown counts down from the server value`() = runTest(dispatcher) {
        val auth = FakeAuthApi().apply { resendResult = ResendResult.Cooldown(3) }
        val vm = vm(auth, AuthScreen.VerifyEmail)
        vm.resend()
        assertEquals(3, vm.state.value.verify.cooldown)
        vm.resend() // ignored while counting down
        assertEquals(1, auth.calls("resendVerification").size)
        advanceTimeBy(1_000); runCurrent()
        assertEquals(2, vm.state.value.verify.cooldown)
        advanceTimeBy(2_000); runCurrent()
        assertEquals(0, vm.state.value.verify.cooldown)
        auth.resendResult = ResendResult.Sent(nextRequiresCaptcha = true, captchaQuestion = null)
        vm.resend()
        assertEquals(2, auth.calls("resendVerification").size)
        assertEquals(Res.string.auth__verifyemail_newcodesent, vm.state.value.notice?.res)
        assertEquals("Resend code (1:05)", resendLabel("Resend code", 65))
        assertEquals("Resend code", resendLabel("Resend code", 0))
    }

    /** Plan L6 test 6: lost 2FA asks for email + password first, then the emailed code; never the code first. */
    @Test
    fun `lost 2FA runs request then verify and returns to login with the notice`() {
        val auth = FakeAuthApi()
        val vm = AuthFlowViewModel(
            auth = auth, server = "https://track.example.org", start = AuthScreen.LostTwoFactor, timezone = "UTC",
            prefillEmail = "ana@example.org", prefillPassword = "pw", finish = { session },
        )
        assertEquals(TwoFaStep.Request, vm.state.value.lost2fa.step)
        vm.editLost2fa { it.copy(code = "999999") }
        vm.submitLost2fa()
        assertEquals(listOf(Reset2faStep.Request("ana@example.org", "pw")), auth.calls("reset2fa").map { it.args[0] })
        assertEquals(TwoFaStep.Verify, vm.state.value.lost2fa.step)
        assertEquals("", vm.state.value.lost2fa.password) // not kept once sent

        vm.editLost2fa { it.copy(code = "123456") }
        vm.submitLost2fa()
        assertEquals(Reset2faStep.Verify("123456"), auth.calls("reset2fa")[1].args[0])
        assertEquals(AuthExit.ToLogin(Msg(null, Res.string.auth__login_twofaremovedsuccess)), vm.state.value.exit)
    }

    @Test
    fun `lost 2FA shows the server's refusal and stays on the request`() {
        val auth = FakeAuthApi().apply { reset2faResult = Reset2faResult.Failed("Email is not configured on this server.") }
        val vm = AuthFlowViewModel(auth, "https://x", AuthScreen.LostTwoFactor, "UTC", prefillEmail = "a@b.c", prefillPassword = "pw", finish = { session })
        vm.submitLost2fa()
        assertEquals("Email is not configured on this server.", vm.state.value.error?.text)
        assertEquals(TwoFaStep.Request, vm.state.value.lost2fa.step)
    }

    @Test
    fun `forgot then reset sends the code, then the new password, then returns to login`() {
        val auth = FakeAuthApi()
        val vm = vm(auth, AuthScreen.ForgotPassword)
        assertEquals("one plus one?", vm.state.value.forgot.captchaQuestion)
        assertEquals("the picture travels with the question", "<svg width=\"150\" height=\"50\"/>", vm.state.value.forgot.captchaSvg)
        vm.editForgot { it.copy(email = "ana@example.org", captcha = "2") }
        vm.submitForgot()
        assertEquals(listOf("ana@example.org", "2"), auth.calls("forgotPassword")[0].args)
        assertEquals(AuthScreen.ResetPassword, vm.state.value.screen)

        auth.resetResult = ResetResult.CodeVerified
        vm.editReset { it.copy(code = "424242") }
        vm.submitReset()
        assertTrue(vm.state.value.reset.codeVerified)
        auth.resetResult = ResetResult.Done
        vm.editReset { it.copy(password = "New-password-12", confirm = "New-password-12") }
        vm.submitReset()
        assertEquals(listOf("", "New-password-12", "New-password-12"), auth.calls("resetPassword")[1].args)
        assertEquals(AuthExit.ToLogin(Msg(null, Res.string.auth__resetpassword_passwordupdatedsuccess)), vm.state.value.exit)
    }

    @Test
    fun `send a new reset code goes back to forgot with the address kept and a fresh captcha`() {
        val auth = FakeAuthApi()
        val vm = vm(auth, AuthScreen.ForgotPassword)
        vm.editForgot { it.copy(email = "ana@example.org", captcha = "2") }
        vm.submitForgot()
        assertEquals(AuthScreen.ResetPassword, vm.state.value.screen)
        val captchas = auth.calls("captcha").size

        vm.sendNewResetCode()
        val s = vm.state.value
        assertEquals(AuthScreen.ForgotPassword, s.screen)
        assertEquals("ana@example.org", s.forgot.email)
        assertEquals("", s.forgot.captcha)
        assertEquals(captchas + 1, auth.calls("captcha").size)
    }

    @Test
    fun `register never offers SSO on iOS`() {
        val name = to.schauer.schautrack.AppConfig.platformName
        try {
            val auth = FakeAuthApi().apply {
                authInfo = to.schauer.schautrack.data.model.AuthInfo(oidc = to.schauer.schautrack.data.model.OidcProvider(label = "Google"))
                registrationInfo = RegistrationInfo(registrationEnabled = true, inviteRequired = false)
            }
            to.schauer.schautrack.AppConfig.platformName = "Android"
            assertTrue(vm(auth, AuthScreen.Register).state.value.register.showSso)
            to.schauer.schautrack.AppConfig.platformName = "iOS"
            assertFalse(vm(auth, AuthScreen.Register).state.value.register.showSso)
        } finally {
            to.schauer.schautrack.AppConfig.platformName = name
        }
    }
}
