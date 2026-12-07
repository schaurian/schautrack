package to.schauer.schautrack.ui.shell

import android.net.Uri
import to.schauer.schautrack.platform.toIncomingLink

/** Returns true when [uri] was this app's OIDC redirect and was delivered. */
fun OidcRedirectBus.offer(uri: Uri?): Boolean = offer(uri?.toIncomingLink())

/** Returns true when [uri] was an invite link. */
fun InviteLinkBus.offer(uri: Uri?): Boolean = offer(uri?.toIncomingLink())
