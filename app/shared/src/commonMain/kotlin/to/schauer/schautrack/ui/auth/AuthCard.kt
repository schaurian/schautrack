package to.schauer.schautrack.ui.auth

import org.jetbrains.compose.resources.StringResource
import to.schauer.schautrack.resources.*
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import to.schauer.schautrack.ui.design.Logo
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StAlert
import to.schauer.schautrack.ui.design.StAlertVariant
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.design.StTextField
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius
import androidx.compose.foundation.border
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.draw.clip

/**
 * The web's guest top bar: logo and name on the left, "Login" (ghost) and
 * "Register" on the right; 56dp, 1dp bottom border.
 */
@Composable
fun GuestHeader(onLogin: (() -> Unit)?, onRegister: (() -> Unit)?) {
    val c = LocalStColors.current
    Column(Modifier.fillMaxWidth().background(c.background.copy(alpha = 0.95f)).windowInsetsPadding(WindowInsets.statusBars)) {
        Row(
            Modifier.fillMaxWidth().height(56.dp).padding(horizontal = 16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Logo(size = 28.dp)
                Text(stringResource(Res.string.common__app_name), style = MaterialTheme.typography.titleMedium, color = c.foreground)
            }
            StButton(stringResource(Res.string.common__nav_login), { onLogin?.invoke() }, variant = StButtonVariant.Ghost, modifier = Modifier.testTag("header-login"))
            StButton(stringResource(Res.string.common__nav_register), { onRegister?.invoke() }, modifier = Modifier.testTag("header-register"))
        }
        StSeparator()
    }
}

/**
 * The web's AuthCard: a page-wide guest frame (header, then a centred
 * max-w-sm card with an h1 title, an optional description, the body and a
 * footer row of secondary links over a top border).
 */
@Composable
fun AuthPage(
    title: String,
    modifier: Modifier = Modifier,
    description: String? = null,
    onLogin: (() -> Unit)? = null,
    onRegister: (() -> Unit)? = null,
    footer: (@Composable RowScope.() -> Unit)? = null,
    below: (@Composable ColumnScope.() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val c = LocalStColors.current
    val shape = RoundedCornerShape(StRadius.xl)
    Column(modifier.fillMaxSize().background(c.background)) {
        GuestHeader(onLogin, onRegister)
        Column(
            Modifier.fillMaxWidth().weight(1f).imePadding().verticalScroll(rememberScrollState())
                .navigationBarsPadding().padding(horizontal = 16.dp, vertical = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Column(
                Modifier.widthIn(max = 384.dp).fillMaxWidth().clip(shape).background(c.card, shape).border(1.dp, c.border, shape),
            ) {
                Column(Modifier.padding(start = 24.dp, end = 24.dp, top = 24.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        title, Modifier.semantics { heading() }.testTag("auth-title"),
                        style = MaterialTheme.typography.headlineSmall, color = c.cardFg,
                    )
                    if (description != null) Text(description, style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
                }
                Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp), content = content)
                if (footer != null) {
                    StSeparator()
                    Row(
                        Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                        content = footer,
                    )
                }
            }
            if (below != null) Column(Modifier.widthIn(max = 384.dp).fillMaxWidth().padding(top = 16.dp), horizontalAlignment = Alignment.CenterHorizontally, content = below)
        }
    }
}

/** A footer text link: 44dp tall, font-medium, underlined (the web's authLinkClass on touch). */
@Composable
fun AuthLink(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true) {
    val c = LocalStColors.current
    Box(
        modifier.heightIn(min = 44.dp).clickable(enabled = enabled, role = Role.Button, onClick = onClick),
        contentAlignment = Alignment.CenterStart,
    ) {
        Text(
            text, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium,
            color = if (enabled) c.foreground else c.mutedFg,
        )
    }
}

/** The server's or the flow's error, above the fields. */
@Composable
fun ErrorAlert(msg: Msg?, modifier: Modifier = Modifier) {
    val text = msg.resolve() ?: return
    StAlert(title = null, description = text, variant = StAlertVariant.Destructive, modifier = modifier.testTag("auth-error"))
}

/** A confirmation or notice (check or info icon). */
@Composable
fun NoticeAlert(msg: Msg?, modifier: Modifier = Modifier, info: Boolean = false) {
    val text = msg.resolve() ?: return
    StAlert(title = null, description = text, icon = if (info) LucideIcons.Info else LucideIcons.CircleCheck, modifier = modifier.testTag("auth-notice"))
}

@Composable
fun Msg?.resolve(): String? = when {
    this == null -> null
    res != null -> stringResource(res)
    !text.isNullOrBlank() -> text
    else -> null
}

/** "or" between the primary submit and the alternative sign-in buttons. */
@Composable
fun OrSeparator(label: String) {
    val c = LocalStColors.current
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        StSeparator(Modifier.weight(1f))
        Text(label, style = MaterialTheme.typography.labelSmall, color = c.mutedFg)
        StSeparator(Modifier.weight(1f))
    }
}

/** A labelled field as the web's TextField; [password] masks it. */
@Composable
fun AuthField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    tag: String,
    modifier: Modifier = Modifier,
    placeholder: String? = null,
    password: Boolean = false,
    keyboardType: KeyboardType = KeyboardType.Text,
    last: Boolean = false,
    onDone: () -> Unit = {},
    enabled: Boolean = true,
    trailing: (@Composable () -> Unit)? = null,
) {
    StTextField(
        value = value, onValueChange = onValueChange, label = label, placeholder = placeholder, enabled = enabled,
        visualTransformation = if (password) PasswordVisualTransformation() else androidx.compose.ui.text.input.VisualTransformation.None,
        keyboardOptions = KeyboardOptions(
            keyboardType = if (password) KeyboardType.Password else keyboardType,
            imeAction = if (last) ImeAction.Done else ImeAction.Next,
        ),
        keyboardActions = KeyboardActions(onDone = { onDone() }),
        trailing = trailing,
        modifier = modifier.fillMaxWidth(),
        fieldModifier = Modifier.testTag(tag),
    )
}

/**
 * The captcha as the web shows it: the picture (when the server sent its [svg]),
 * the plain-text question as the non-visual alternative, then the answer field.
 */
@Composable
fun CaptchaQuestion(
    question: String, fallback: StringResource, value: String, onValueChange: (String) -> Unit, label: String, tag: String, onDone: () -> Unit,
    svg: String = "", alt: String = "",
) {
    val c = LocalStColors.current
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (svg.isNotBlank()) {
            Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                CaptchaImage(svg, alt)
            }
        }
        if (question.isNotBlank()) {
            Text(stringResource(fallback, question), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg, modifier = Modifier.testTag("captcha-question"))
        }
        AuthField(value, onValueChange, label, tag, last = true, onDone = onDone)
    }
}

/** Strips the web's `<termsLink>…</termsLink>` style markup (the app shows the consent as plain text, as the web does now). */
fun stripTags(s: String): String = s.replace(Regex("</?[A-Za-z]+>"), "")
