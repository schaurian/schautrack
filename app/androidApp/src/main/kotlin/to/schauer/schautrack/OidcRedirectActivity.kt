package to.schauer.schautrack

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Bundle

/**
 * Receives the OIDC handoff redirect (`<applicationId>:/oidc-done?code=…&state=…`) and
 * hands it to the [MainActivity] that started the handoff, then finishes.
 *
 * The Custom Tab runs on top of MainActivity in the app's task, and MainActivity is
 * `singleTop`, which only reuses an instance that is on top. With the redirect filter on
 * MainActivity itself, the redirect therefore created a second, fresh MainActivity above
 * the Custom Tab (seen on the w0 emulator, 2026-12-25): a new nav without the step-up
 * sheet and a new OidcRedirectBus, so nothing redeemed the code. Forwarding with
 * CLEAR_TOP | SINGLE_TOP (AppAuth's RedirectUriReceiverActivity pattern) closes the
 * Custom Tab and delivers the redirect to the existing instance's `onNewIntent`. When the
 * system killed the app behind the tab, that instance is first recreated from its saved
 * state, which holds the open step-up sheet and its PKCE verifier (`NavState`).
 */
class OidcRedirectActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        startActivity(forward(this, intent))
        finish()
    }

    companion object {
        /** The intent that delivers [received]'s redirect to the existing MainActivity. */
        fun forward(context: Context, received: Intent?): Intent =
            Intent(context, MainActivity::class.java)
                .setAction(Intent.ACTION_VIEW)
                .setData(received?.data)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
    }
}
