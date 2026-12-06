package to.schauer.schautrack.ui.account

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.PersistableBundle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import kotlinx.coroutines.delay
import to.schauer.schautrack.R
import to.schauer.schautrack.data.model.ApiToken
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StAlert
import to.schauer.schautrack.ui.design.StAlertDialog
import to.schauer.schautrack.ui.design.StAlertVariant
import to.schauer.schautrack.ui.design.StBadge
import to.schauer.schautrack.ui.design.StBadgeVariant
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonSize
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCheckbox
import to.schauer.schautrack.ui.design.StCheckboxRow
import to.schauer.schautrack.ui.design.StIconButton
import to.schauer.schautrack.ui.design.StSelect
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.design.StSheet
import to.schauer.schautrack.ui.design.StSkeleton
import to.schauer.schautrack.ui.design.StTextField
import to.schauer.schautrack.ui.shell.openInBrowser as openCustomTab
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius
import to.schauer.schautrack.ui.theme.VectorInk
import java.time.Instant
import java.time.LocalDate
import java.time.OffsetDateTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle

/** Renders the open Account sheet, if any. */
@Composable
fun AccountSheets(
    vm: AccountViewModel,
    s: AccountState,
    me: Me,
    serverUrl: String,
    openInBrowser: (String) -> Unit,
    onPickImport: () -> Unit,
) {
    when (s.sheet) {
        AccountSheet.Email -> EmailSheet(vm, s)
        AccountSheet.EmailVerify -> EmailVerifySheet(vm, s)
        AccountSheet.Password -> PasswordSheet(vm, s)
        AccountSheet.TwoFactor -> TwoFactorSheet(vm, s)
        AccountSheet.Passkeys -> PasskeysSheet(vm, s)
        AccountSheet.Sso -> SsoSheet(vm, s)
        AccountSheet.Tokens -> TokensSheet(vm, s, me, serverUrl, openInBrowser)
        AccountSheet.Import -> ImportSheet(vm, s, onPickImport)
        AccountSheet.Delete -> DeleteSheet(vm, s)
        null -> Unit
    }
}

@Composable
private fun Message(s: AccountState) {
    val m = s.message ?: return
    val text = m.text ?: m.res?.let { stringResource(it) } ?: return
    StAlert(
        null, description = text, modifier = Modifier.testTag(if (m.isError) "account-error" else "account-success"),
        variant = if (m.isError) StAlertVariant.Destructive else StAlertVariant.Default,
        icon = if (m.isError) LucideIcons.CircleAlert else LucideIcons.CircleCheck,
    )
}

@Composable
private fun Muted(text: String, modifier: Modifier = Modifier) =
    Text(text, modifier, style = MaterialTheme.typography.bodyMedium, color = LocalStColors.current.mutedFg)

private val passwordField = KeyboardOptions(keyboardType = KeyboardType.Password)

// ---- email ----

@Composable
private fun EmailSheet(vm: AccountViewModel, s: AccountState) {
    var email by remember { mutableStateOf("") }
    StSheet(vm::close, stringResource(R.string.settings__email_heading), testTag = "email-sheet") {
        Muted(stringResource(R.string.settings__email_current, s.settings?.user?.email.orEmpty()))
        Message(s)
        StTextField(
            email, { email = it }, label = stringResource(R.string.settings__email_newemaillabel),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email), fieldModifier = Modifier.testTag("email-new"),
        )
        StButton(
            stringResource(R.string.settings__email_submit), { vm.requestEmailChange(email) },
            Modifier.fillMaxWidth().testTag("email-submit"), loading = s.busy == AccountBusy.Email, enabled = email.isNotBlank(),
        )
    }
}

@Composable
private fun EmailVerifySheet(vm: AccountViewModel, s: AccountState) {
    var code by remember { mutableStateOf("") }
    StSheet(vm::close, stringResource(R.string.auth__verifyemailchange_title), testTag = "email-verify-sheet") {
        Message(s)
        StTextField(
            code, { code = it.trim() }, label = stringResource(R.string.auth__verifyemailchange_verificationcodelabel),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), fieldModifier = Modifier.testTag("email-code"),
        )
        StButton(
            stringResource(R.string.auth__verifyemailchange_verify), { vm.verifyEmailChange(code) },
            Modifier.fillMaxWidth().testTag("email-verify"), loading = s.busy == AccountBusy.EmailVerify, enabled = code.isNotEmpty(),
        )
        StButton(
            stringResource(R.string.auth__verifyemailchange_cancel), vm::cancelEmailChange,
            Modifier.fillMaxWidth().testTag("email-cancel"), variant = StButtonVariant.Ghost, loading = s.busy == AccountBusy.EmailCancel,
        )
    }
}

// ---- password ----

@Composable
private fun PasswordSheet(vm: AccountViewModel, s: AccountState) {
    var new by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    LaunchedEffect(s.message) {
        if (s.message?.res == R.string.settings__password_updated) { new = ""; confirm = "" }
    }
    StSheet(vm::close, stringResource(R.string.settings__password_heading), testTag = "password-sheet") {
        Message(s)
        StTextField(
            new, { new = it }, label = stringResource(R.string.settings__password_newlabel),
            visualTransformation = PasswordVisualTransformation(), keyboardOptions = passwordField, fieldModifier = Modifier.testTag("password-new"),
        )
        StTextField(
            confirm, { confirm = it }, label = stringResource(R.string.settings__password_confirmlabel),
            visualTransformation = PasswordVisualTransformation(), keyboardOptions = passwordField, fieldModifier = Modifier.testTag("password-confirm"),
        )
        StButton(
            stringResource(R.string.settings__password_submit), { vm.changePassword(new, confirm) },
            Modifier.fillMaxWidth().testTag("password-submit"), loading = s.busy == AccountBusy.Password,
            enabled = new.length >= 10 && confirm.isNotEmpty(),
        )
    }
}

// ---- 2FA ----

@Composable
private fun StepList(current: Int) {
    val c = LocalStColors.current
    val labels = listOf(R.string.settings__twofasteps_scan, R.string.settings__twofasteps_confirm, R.string.settings__twofasteps_backup)
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        labels.forEachIndexed { i, res ->
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Box(
                    Modifier.size(24.dp)
                        .background(if (i < current) c.foreground else Color.Transparent, CircleShape)
                        .border(1.dp, if (i <= current) c.foreground else c.border, CircleShape),
                    contentAlignment = Alignment.Center,
                ) {
                    if (i < current) Icon(LucideIcons.Check, null, tint = c.background, modifier = Modifier.size(14.dp))
                    else Text("${i + 1}", style = MaterialTheme.typography.labelSmall, color = if (i == current) c.foreground else c.mutedFg)
                }
                Text(
                    stringResource(res), style = MaterialTheme.typography.bodyMedium,
                    fontWeight = if (i == current) FontWeight.Medium else FontWeight.Normal,
                    color = if (i == current) c.foreground else c.mutedFg,
                )
            }
        }
    }
}

/** Copies [text]; secrets are marked sensitive and wiped from the clipboard after [clearAfterMs]. */
internal fun copySecret(context: Context, text: String) {
    val cm = context.getSystemService(ClipboardManager::class.java) ?: return
    val clip = ClipData.newPlainText("schautrack", text)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
    }
    cm.setPrimaryClip(clip)
}

internal fun clearClipboard(context: Context) {
    val cm = context.getSystemService(ClipboardManager::class.java) ?: return
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) cm.clearPrimaryClip() else cm.setPrimaryClip(ClipData.newPlainText("", ""))
}

/** "Copied" state for [CLIPBOARD_CLEAR_MS]; then the clipboard is wiped. */
@Composable
private fun rememberCopier(): Pair<Boolean, (String) -> Unit> {
    val context = LocalContext.current
    var copiedAt by remember { mutableLongStateOf(0L) }
    LaunchedEffect(copiedAt) {
        if (copiedAt == 0L) return@LaunchedEffect
        delay(CLIPBOARD_CLEAR_MS)
        clearClipboard(context)
        copiedAt = 0L
    }
    return (copiedAt != 0L) to { text -> copySecret(context, text); copiedAt = System.currentTimeMillis() }
}

const val CLIPBOARD_CLEAR_MS = 60_000L

@Composable
private fun SecretCode(text: String, modifier: Modifier = Modifier) {
    val c = LocalStColors.current
    Text(
        text, modifier.background(c.muted, RoundedCornerShape(StRadius.md)).padding(horizontal = 12.dp, vertical = 8.dp),
        style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Monospace, color = c.foreground,
    )
}

/** The otpauth URL as a QR code, dark on light in either theme so it scans. */
@Composable
private fun QrCode(content: String, modifier: Modifier = Modifier) {
    val matrix = remember(content) {
        runCatching { QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, 0, 0, mapOf(EncodeHintType.MARGIN to 0)) }.getOrNull()
    } ?: return
    Box(modifier.background(Color.White, RoundedCornerShape(StRadius.lg)).padding(12.dp)) { // raw-colour-ok: scanners need a white quiet zone in either theme
        Canvas(Modifier.size(192.dp).testTag("totp-qr")) {
            val cell = size.width / matrix.width
            for (y in 0 until matrix.height) for (x in 0 until matrix.width) {
                if (matrix.get(x, y)) drawRect(VectorInk, Offset(x * cell, y * cell), Size(cell + 0.5f, cell + 0.5f))
            }
        }
    }
}

@Composable
private fun TwoFactorSheet(vm: AccountViewModel, s: AccountState) {
    val context = LocalContext.current
    val (copied, copy) = rememberCopier()
    val saveCodes = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri: Uri? ->
        val codes = vm.state.value.backupCodes
        if (uri != null && codes != null) runCatching {
            context.contentResolver.openOutputStream(uri)?.use { it.write(codes.joinToString("\n").toByteArray()) }
        }
    }
    val enabled = s.settings?.user?.totpEnabled == true
    StSheet(vm::close, stringResource(R.string.settings__twofa_heading), testTag = "twofa-sheet", secure = true) {
        val codes = s.backupCodes
        val setup = s.totpSetup
        when {
            codes != null -> {
                if (s.backupFromSetup) StepList(2)
                Message(s)
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(stringResource(R.string.settings__twofa_backupcodestitle), style = MaterialTheme.typography.titleMedium)
                    Muted(stringResource(R.string.settings__twofa_backupcodesdescription))
                }
                val c = LocalStColors.current
                Column(
                    Modifier.fillMaxWidth().background(c.muted, RoundedCornerShape(StRadius.lg)).border(1.dp, c.border, RoundedCornerShape(StRadius.lg))
                        .padding(12.dp).testTag("backup-codes"),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    codes.chunked(2).forEach { pair ->
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            pair.forEach { code ->
                                Text(
                                    code, Modifier.weight(1f).background(c.background, RoundedCornerShape(4.dp)).padding(vertical = 6.dp),
                                    fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyMedium,
                                    textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                                )
                            }
                            if (pair.size == 1) Box(Modifier.weight(1f))
                        }
                    }
                }
                StButton(
                    stringResource(if (copied) R.string.settings__twofa_copied else R.string.settings__twofa_copyall),
                    { copy(codes.joinToString("\n")) }, Modifier.fillMaxWidth(), variant = StButtonVariant.Outline,
                    icon = if (copied) LucideIcons.Check else LucideIcons.Copy,
                )
                StButton(
                    stringResource(R.string.settings__twofa_download), { saveCodes.launch("schautrack-backup-codes.txt") },
                    Modifier.fillMaxWidth(), variant = StButtonVariant.Outline, icon = LucideIcons.Download,
                )
                StButton(stringResource(R.string.settings__twofa_done), vm::backupCodesDone, Modifier.fillMaxWidth().testTag("backup-done"))
            }
            enabled -> {
                Message(s)
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(LucideIcons.CircleCheck, null, Modifier.size(16.dp))
                    Text(stringResource(R.string.settings__twofa_enablednotice), style = MaterialTheme.typography.bodyMedium)
                }
                StButton(
                    stringResource(if (s.busy == AccountBusy.Regenerate) R.string.settings__twofa_regenerating else R.string.settings__twofa_regeneratebackupcodes),
                    vm::regenerateBackupCodes, Modifier.fillMaxWidth().testTag("twofa-regenerate"),
                    variant = StButtonVariant.Outline, loading = s.busy == AccountBusy.Regenerate,
                )
                StSeparator()
                StButton(
                    stringResource(R.string.settings__twofa_disablebutton), vm::totpDisable, Modifier.fillMaxWidth().testTag("twofa-disable"),
                    variant = StButtonVariant.DestructiveOutline, loading = s.busy == AccountBusy.TotpDisable,
                )
            }
            setup != null && s.twoFaStep == TwoFaStep.Scan -> {
                StepList(0)
                Message(s)
                Muted(stringResource(R.string.settings__twofa_scanqr))
                Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) { QrCode(setup.otpauthUrl) }
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    SecretCode(setup.secret, Modifier.weight(1f).testTag("totp-secret"))
                    StIconButton(
                        if (copied) LucideIcons.Check else LucideIcons.Copy,
                        stringResource(if (copied) R.string.settings__twofa_copied else R.string.settings__twofa_copy),
                        { copy(setup.secret) }, variant = StButtonVariant.Outline,
                    )
                }
                StButton(stringResource(R.string.common__stepup_continue), { vm.totpStep(TwoFaStep.Confirm) }, Modifier.fillMaxWidth().testTag("totp-continue"))
                StButton(stringResource(R.string.settings__twofa_cancel), vm::totpCancel, Modifier.fillMaxWidth(), variant = StButtonVariant.Ghost)
            }
            setup != null -> {
                var code by remember { mutableStateOf("") }
                StepList(1)
                Message(s)
                StTextField(
                    code, { code = it.filter(Char::isDigit).take(6) }, label = stringResource(R.string.settings__twofa_verificationcodelabel),
                    placeholder = stringResource(R.string.settings__twofa_verificationcodeplaceholder),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), fieldModifier = Modifier.testTag("totp-code"),
                )
                StButton(
                    stringResource(R.string.settings__twofa_activate), { vm.totpEnable(code) }, Modifier.fillMaxWidth().testTag("totp-activate"),
                    loading = s.busy == AccountBusy.TotpEnable, enabled = code.length == 6,
                )
                StButton(stringResource(R.string.common__ui_back), { vm.totpStep(TwoFaStep.Scan) }, Modifier.fillMaxWidth(), variant = StButtonVariant.Ghost)
            }
            else -> {
                Message(s)
                StepList(0)
                StButton(
                    stringResource(R.string.settings__twofa_setupbutton), vm::totpSetup, Modifier.fillMaxWidth().testTag("twofa-setup"),
                    loading = s.busy == AccountBusy.TotpSetup,
                )
            }
        }
    }
}

// ---- passkeys ----

@Composable
private fun PasskeysSheet(vm: AccountViewModel, s: AccountState) {
    val context = LocalContext.current
    val c = LocalStColors.current
    var newName by remember { mutableStateOf("") }
    var editing by remember { mutableStateOf<Long?>(null) }
    var editName by remember { mutableStateOf("") }
    val defaultName = stringResource(R.string.settings__passkey_defaultname)
    StSheet(vm::close, stringResource(R.string.settings__passkey_heading), testTag = "passkeys-sheet") {
        Message(s)
        val list = s.passkeys
        if (list == null) {
            StSkeleton(Modifier.fillMaxWidth().heightIn(min = 44.dp))
            StSkeleton(Modifier.fillMaxWidth().heightIn(min = 44.dp))
            return@StSheet
        }
        if (list.isEmpty()) {
            DashedEmpty(AccountIcons.KeyRound, stringResource(R.string.settings__passkey_empty))
        } else {
            ListFrame {
                list.forEachIndexed { i, pk ->
                    if (i > 0) StSeparator()
                    Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp).testTag("passkey-row")) {
                        if (editing == pk.id) {
                            StTextField(
                                editName, { editName = it.take(50) },
                                trailing = {
                                    StIconButton(LucideIcons.Check, stringResource(R.string.common__ui_save), {
                                        vm.renamePasskey(pk.id, editName); editing = null
                                    })
                                },
                            )
                        } else {
                            Row(
                                Modifier.heightIn(min = 44.dp).clickable { editing = pk.id; editName = pk.name },
                                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(pk.name, style = MaterialTheme.typography.labelLarge, modifier = Modifier.weight(1f, fill = false))
                                Icon(LucideIcons.Pencil, stringResource(R.string.settings__passkey_renametitle), Modifier.size(14.dp), tint = c.mutedFg)
                            }
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                pk.lastUsedAt?.let { stringResource(R.string.settings__passkey_usedon, formatDate(it)) }
                                    ?: stringResource(R.string.settings__passkey_neverused),
                                style = MaterialTheme.typography.bodySmall, color = c.mutedFg, modifier = Modifier.weight(1f),
                            )
                            StButton(
                                stringResource(R.string.settings__passkey_remove), { vm.deletePasskey(pk.id) },
                                variant = StButtonVariant.Ghost, size = StButtonSize.Sm,
                            )
                        }
                    }
                }
            }
            Muted(pluralStringResource(R.plurals.settings__passkey_countused, list.size, list.size.toString()))
        }
        if (list.size < 10) {
            StSeparator()
            if (!Passkeys.supported()) {
                StAlert(null, description = stringResource(R.string.passkey_needs_android14), icon = LucideIcons.Info)
            } else {
                StTextField(newName, { newName = it.take(50) }, placeholder = stringResource(R.string.settings__passkey_nameplaceholder), fieldModifier = Modifier.testTag("passkey-name"))
                StButton(
                    stringResource(R.string.settings__passkey_add),
                    { vm.addPasskey(newName, defaultName) { json -> Passkeys.create(context, json) }; newName = "" },
                    Modifier.fillMaxWidth().testTag("passkey-add"), loading = s.busy == AccountBusy.PasskeyAdd, enabled = newName.isNotBlank(),
                )
            }
        }
    }
}

@Composable
private fun DashedEmpty(icon: androidx.compose.ui.graphics.vector.ImageVector, text: String) {
    val c = LocalStColors.current
    Column(
        Modifier.fillMaxWidth().border(1.dp, c.border, RoundedCornerShape(StRadius.lg)).padding(horizontal = 16.dp, vertical = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Icon(icon, null, Modifier.size(24.dp), tint = c.mutedFg)
        Muted(text)
    }
}

@Composable
private fun ListFrame(content: @Composable () -> Unit) {
    val c = LocalStColors.current
    Column(Modifier.fillMaxWidth().border(1.dp, c.border, RoundedCornerShape(StRadius.lg))) { content() }
}

// ---- SSO ----

@Composable
private fun SsoSheet(vm: AccountViewModel, s: AccountState) {
    val context = LocalContext.current
    val provider = s.authInfo?.oidc ?: return
    val linked = s.settings?.user?.oidcLinked == true
    var confirm by remember { mutableStateOf(false) }
    StSheet(vm::close, stringResource(R.string.settings__oidc_heading), testTag = "sso-sheet") {
        Message(s)
        Row(
            Modifier.fillMaxWidth().border(1.dp, LocalStColors.current.border, RoundedCornerShape(StRadius.lg)).padding(12.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(provider.label, style = MaterialTheme.typography.labelLarge)
                StBadge(
                    stringResource(if (linked) R.string.settings__link_linked else R.string.settings__accountsections_notlinked),
                    variant = if (linked) StBadgeVariant.Secondary else StBadgeVariant.Outline,
                )
            }
            if (linked) {
                StButton(
                    stringResource(R.string.settings__oidc_unlink), { confirm = true }, size = StButtonSize.Sm,
                    variant = StButtonVariant.DestructiveOutline, loading = s.busy == AccountBusy.Sso,
                )
            } else {
                StButton(
                    stringResource(R.string.settings__oidc_link), { openCustomTab(context, vm.ssoLinkUrl(oidcRedirectUri())) },
                    size = StButtonSize.Sm, loading = s.busy == AccountBusy.Sso, modifier = Modifier.testTag("sso-link"),
                )
            }
        }
    }
    if (confirm) {
        StAlertDialog(
            title = stringResource(R.string.settings__confirmunlink_title, provider.label),
            text = stringResource(R.string.settings__confirmunlink_body),
            confirmLabel = stringResource(R.string.settings__confirmunlink_confirm),
            onConfirm = { confirm = false; vm.ssoUnlink() }, onDismissRequest = { confirm = false }, destructive = true,
        )
    }
}

// ---- API tokens ----

internal fun formatDate(iso: String): String {
    val instant = runCatching { OffsetDateTime.parse(iso).toInstant() }.getOrNull()
        ?: runCatching { Instant.parse(iso) }.getOrNull()
    val date = instant?.atZone(ZoneId.systemDefault())?.toLocalDate() ?: runCatching { LocalDate.parse(iso.take(10)) }.getOrNull()
    return date?.format(DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM)) ?: iso
}

@Composable
private fun TokensSheet(vm: AccountViewModel, s: AccountState, me: Me, serverUrl: String, openInBrowser: (String) -> Unit) {
    val c = LocalStColors.current
    val (copied, copy) = rememberCopier()
    var formOpen by remember { mutableStateOf(false) }
    var name by remember { mutableStateOf("") }
    var selected by remember { mutableStateOf(listOf<String>()) }
    var expiry by remember { mutableStateOf<Int?>(90) }
    val list = s.tokens
    StSheet(vm::close, stringResource(R.string.settings__apitokens_heading), testTag = "tokens-sheet", secure = true) {
        if (list == null) {
            StSkeleton(Modifier.fillMaxWidth().heightIn(min = 56.dp))
            return@StSheet
        }
        Muted(stringResource(R.string.settings__apitokens_intro))
        Text(
            stringResource(R.string.settings__apitokens_speclink),
            Modifier.clickable { openInBrowser(serverUrl.trimEnd('/') + "/api/v1/docs") }.padding(vertical = 4.dp),
            style = MaterialTheme.typography.labelLarge, textDecoration = TextDecoration.Underline,
        )
        Message(s)
        val fresh = s.freshToken
        if (fresh != null) {
            Column(
                Modifier.fillMaxWidth().border(1.dp, c.foreground, RoundedCornerShape(StRadius.lg)).padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(stringResource(R.string.settings__apitokens_copynow), style = MaterialTheme.typography.labelLarge)
                SecretCode(fresh, Modifier.fillMaxWidth().testTag("api-token-secret"))
                StButton(
                    stringResource(if (copied) R.string.settings__apitokens_copied else R.string.settings__apitokens_copy),
                    { copy(fresh) }, Modifier.fillMaxWidth(), variant = StButtonVariant.Outline,
                    icon = if (copied) LucideIcons.Check else LucideIcons.Copy,
                )
                StButton(stringResource(R.string.settings__apitokens_dismiss), vm::dismissFreshToken, Modifier.fillMaxWidth().testTag("api-token-dismiss"))
            }
        }
        if (list.tokens.isEmpty() && !formOpen) DashedEmpty(AccountIcons.KeyRound, stringResource(R.string.settings__apitokens_empty))
        if (list.tokens.isNotEmpty()) {
            ListFrame {
                list.tokens.forEachIndexed { i, t ->
                    if (i > 0) StSeparator()
                    TokenRow(t, own = !vm.canRevoke(t.id), onRevoke = { vm.revokeToken(t.id) })
                }
            }
        }
        val live = list.tokens.count { !it.expired }
        val atLimit = list.max in 1..live
        if (!formOpen && !atLimit) {
            StButton(stringResource(R.string.settings__apitokens_newtoken), { formOpen = true }, Modifier.fillMaxWidth().testTag("api-token-new"))
        }
        if (atLimit && !formOpen) Muted(stringResource(R.string.settings__apitokens_atlimit, list.max.toString()))
        if (formOpen) {
            Column(
                Modifier.fillMaxWidth().border(1.dp, c.border, RoundedCornerShape(StRadius.lg)).padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                StTextField(name, { name = it.take(60) }, placeholder = stringResource(R.string.settings__apitokens_nameplaceholder), fieldModifier = Modifier.testTag("api-token-name"))
                Text(stringResource(R.string.settings__apitokens_scopeslabel), style = MaterialTheme.typography.labelLarge)
                Column(Modifier.border(1.dp, c.border, RoundedCornerShape(StRadius.md)).padding(4.dp)) {
                    list.scopes.forEach { sc ->
                        val on = sc.scope in selected
                        Row(
                            Modifier.fillMaxWidth().heightIn(min = 44.dp).clickable { selected = if (on) selected - sc.scope else selected + sc.scope }
                                .testTag("api-token-scope-${sc.scope}").padding(horizontal = 8.dp, vertical = 8.dp),
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            StCheckbox(on, null, Modifier.padding(top = 2.dp))
                            Column {
                                Text(sc.scope, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                                Text(sc.description, style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
                            }
                        }
                    }
                }
                StSelect(
                    expiry,
                    listOf(
                        30 to stringResource(R.string.settings__apitokens_expiry30),
                        90 to stringResource(R.string.settings__apitokens_expiry90),
                        365 to stringResource(R.string.settings__apitokens_expiry365),
                        null to stringResource(R.string.settings__apitokens_expirynever),
                    ),
                    { expiry = it }, label = stringResource(R.string.settings__apitokens_expirylabel), testTag = "api-token-expiry",
                )
                StButton(
                    stringResource(R.string.settings__apitokens_create),
                    { vm.createToken(name, selected, expiry); formOpen = false; name = ""; selected = emptyList(); expiry = 90 },
                    Modifier.fillMaxWidth().testTag("api-token-create"), loading = s.busy == AccountBusy.TokenCreate,
                    enabled = name.isNotBlank() && selected.isNotEmpty(),
                )
                StButton(stringResource(R.string.settings__apitokens_cancel), { formOpen = false }, Modifier.fillMaxWidth(), variant = StButtonVariant.Ghost)
            }
        }
    }
}

@Composable
private fun TokenRow(t: ApiToken, own: Boolean, onRevoke: () -> Unit) {
    val c = LocalStColors.current
    Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp).testTag("api-token-row"), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(t.name, style = MaterialTheme.typography.labelLarge, color = if (t.expired) c.mutedFg else c.foreground, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                if (t.expired) StBadge(stringResource(R.string.settings__apitokens_expiredbadge), variant = StBadgeVariant.Outline)
                if (own) StBadge(stringResource(R.string.tokens_this_device), variant = StBadgeVariant.Secondary, modifier = Modifier.testTag("api-token-own"))
            }
            Text("${t.prefix}… · ${t.scopes.joinToString(", ")}", style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
            val used = t.lastUsedAt?.let { stringResource(R.string.settings__apitokens_usedon, formatDate(it)) }
                ?: stringResource(R.string.settings__apitokens_neverused)
            val exp = t.expiresAt?.let {
                stringResource(if (t.expired) R.string.settings__apitokens_expiredon else R.string.settings__apitokens_expires, formatDate(it))
            }
            Text(listOfNotNull(used, exp).joinToString(" · "), style = MaterialTheme.typography.bodySmall, color = if (t.expired) c.destructiveText else c.mutedFg)
        }
        if (!own) {
            StButton(
                stringResource(R.string.settings__apitokens_revoke), onRevoke, Modifier.testTag("api-token-revoke"),
                variant = StButtonVariant.Ghost, size = StButtonSize.Sm,
            )
        }
    }
}

// ---- import ----

@Composable
private fun ImportSheet(vm: AccountViewModel, s: AccountState, onPick: () -> Unit) {
    val c = LocalStColors.current
    var confirm by remember { mutableStateOf(false) }
    StSheet(vm::close, stringResource(R.string.settings__data_importlabel), testTag = "import-sheet") {
        Muted(stringResource(R.string.settings__data_importdescription))
        Message(s)
        StButton(
            onPick, Modifier.fillMaxWidth().heightIn(min = 56.dp).testTag("import-choose"), variant = StButtonVariant.Outline,
            loading = s.busy == AccountBusy.ImportDryRun,
        ) {
            Icon(AccountIcons.FileJson, null, Modifier.size(16.dp), tint = c.mutedFg)
            Text(s.importFile ?: stringResource(R.string.settings__data_choosefile), style = MaterialTheme.typography.bodyMedium, maxLines = 1, modifier = Modifier.weight(1f))
        }
        val report = s.importReport
        if (report != null) {
            Column(
                Modifier.fillMaxWidth().background(c.card, RoundedCornerShape(StRadius.lg)).border(1.dp, c.border, RoundedCornerShape(StRadius.lg))
                    .padding(horizontal = 16.dp, vertical = 12.dp).testTag(if (report.dryRun) "import-dry-run" else "import-report"),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Text(report.message, style = MaterialTheme.typography.bodyMedium)
                report.skipped.rows.forEach { r ->
                    Text("${r.kind} #${r.index}${r.date?.let { " ($it)" }.orEmpty()}: ${r.reason}", style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
                }
                if (report.skipped.total > report.skipped.reported) {
                    Text("+${report.skipped.total - report.skipped.reported}", style = MaterialTheme.typography.bodySmall, color = c.mutedFg)
                }
            }
        }
        StButton(
            stringResource(R.string.settings__data_importbutton), { confirm = true },
            Modifier.fillMaxWidth().testTag("import-submit"), variant = StButtonVariant.Destructive,
            loading = s.busy == AccountBusy.Import, enabled = report?.dryRun == true && s.importFile != null,
        )
    }
    if (confirm) {
        StAlertDialog(
            title = stringResource(R.string.settings__confirmimport_title),
            text = "${stringResource(R.string.settings__confirmimport_descriptionprefix)} ${s.importFile.orEmpty()} ${stringResource(R.string.settings__confirmimport_descriptionsuffix)}",
            confirmLabel = stringResource(R.string.settings__confirmimport_replaceall),
            cancelLabel = stringResource(R.string.settings__confirmimport_cancel),
            onConfirm = { confirm = false; vm.importConfirmed() }, onDismissRequest = { confirm = false }, destructive = true,
        )
    }
}

// ---- delete account ----

@Composable
private fun DeleteSheet(vm: AccountViewModel, s: AccountState) {
    val c = LocalStColors.current
    var confirmed by remember { mutableStateOf(false) }
    StSheet(vm::close, stringResource(R.string.auth__deleteaccount_title), description = stringResource(R.string.auth__deleteaccount_description), testTag = "delete-sheet") {
        Box(Modifier.size(40.dp).border(1.dp, c.destructive, CircleShape), contentAlignment = Alignment.Center) {
            Icon(LucideIcons.TriangleAlert, null, Modifier.size(20.dp), tint = c.destructiveText)
        }
        Message(s)
        StCheckboxRow(stringResource(R.string.auth__deleteaccount_confirmcheckboxlabel), confirmed, { confirmed = it }, testTag = "delete-confirm")
        StButton(
            stringResource(R.string.auth__deleteaccount_submit), vm::deleteAccount, Modifier.fillMaxWidth().testTag("delete-submit"),
            variant = StButtonVariant.Destructive, loading = s.busy == AccountBusy.Delete, enabled = confirmed,
        )
        if (!confirmed) Muted(stringResource(R.string.auth__deleteflow_hint), Modifier.fillMaxWidth())
        StButton(stringResource(R.string.auth__deleteflow_cancel), vm::close, Modifier.fillMaxWidth(), variant = StButtonVariant.Ghost)
    }
}
