package to.schauer.schautrack.ui.login

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import to.schauer.schautrack.ui.common.ErrorText

@Composable
fun LoginScreen(vm: LoginViewModel, notice: String?, onOpenWeb: (server: String) -> Unit) {
    val s by vm.state.collectAsStateWithLifecycle()
    Column(
        Modifier
            .fillMaxSize()
            .systemBarsPadding()
            .imePadding()
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Spacer(Modifier.height(32.dp))
        Text("Schautrack", style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.Bold)
        Text(
            when (s.stage) {
                LoginStage.Credentials -> "Sign in to your server"
                LoginStage.Totp -> "Two-factor authentication"
                LoginStage.EmailCode -> "Verify your email"
            },
            style = MaterialTheme.typography.bodyLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        notice?.let { Text(it, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("login-notice")) }
        Spacer(Modifier.height(8.dp))

        when (s.stage) {
            LoginStage.Credentials -> {
                OutlinedTextField(
                    value = s.server, onValueChange = vm::onServer, label = { Text("Server") },
                    singleLine = true, enabled = !s.busy,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Next),
                    supportingText = { Text("Your Schautrack server, e.g. https://schautrack.example.org") },
                    modifier = Modifier.fillMaxWidth().testTag("login-server"),
                )
                OutlinedTextField(
                    value = s.email, onValueChange = vm::onEmail, label = { Text("Email") },
                    singleLine = true, enabled = !s.busy,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email, imeAction = ImeAction.Next),
                    modifier = Modifier.fillMaxWidth().testTag("login-email"),
                )
                OutlinedTextField(
                    value = s.password, onValueChange = vm::onPassword, label = { Text("Password") },
                    singleLine = true, enabled = !s.busy,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        imeAction = if (s.captchaQuestion != null) ImeAction.Next else ImeAction.Done,
                    ),
                    keyboardActions = KeyboardActions(onDone = { vm.submit() }),
                    modifier = Modifier.fillMaxWidth().testTag("login-password"),
                )
                s.captchaQuestion?.let { q ->
                    Text(q.ifBlank { "Please confirm you are human." }, style = MaterialTheme.typography.bodyMedium)
                    OutlinedTextField(
                        value = s.captchaAnswer, onValueChange = vm::onCaptcha, label = { Text("Answer") },
                        singleLine = true, enabled = !s.busy,
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                        keyboardActions = KeyboardActions(onDone = { vm.submit() }),
                        modifier = Modifier.fillMaxWidth().testTag("login-captcha"),
                    )
                }
            }
            LoginStage.Totp, LoginStage.EmailCode -> {
                Text(
                    if (s.stage == LoginStage.Totp) "Enter the 6-digit code from your authenticator app, or a backup code."
                    else "We sent a verification code to ${s.email.trim()}. Enter it below.",
                    style = MaterialTheme.typography.bodyMedium,
                )
                OutlinedTextField(
                    value = s.code, onValueChange = vm::onCode, label = { Text("Code") },
                    singleLine = true, enabled = !s.busy,
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                    keyboardActions = KeyboardActions(onDone = { vm.submit() }),
                    modifier = Modifier.fillMaxWidth().testTag("login-code"),
                )
            }
        }

        s.error?.let { ErrorText(it) }

        Button(onClick = vm::submit, enabled = !s.busy, modifier = Modifier.fillMaxWidth().height(52.dp).testTag("login-submit")) {
            if (s.busy) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
            else Text(if (s.stage == LoginStage.Credentials) "Sign in" else "Continue")
        }
        if (s.stage != LoginStage.Credentials) {
            TextButton(onClick = vm::restart, enabled = !s.busy) { Text("Start over") }
        }
        Spacer(Modifier.height(8.dp))
        Text(
            "Passkeys, single sign-on, registration and password reset are available in the web version.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        TextButton(onClick = { onOpenWeb(s.server) }, modifier = Modifier.testTag("login-open-web")) {
            Text(if (s.suggestWeb) "Open the web version instead" else "Open web version")
        }
    }
}
