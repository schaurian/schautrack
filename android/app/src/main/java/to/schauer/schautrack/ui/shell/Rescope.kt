package to.schauer.schautrack.ui.shell

import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.MintedToken
import to.schauer.schautrack.data.api.AuthApi
import to.schauer.schautrack.data.scopesToRequest

/**
 * Decided question 9: the scopes this app would request from a server whose
 * grantable catalogue is [catalogue] that the current token lacks. A scope the
 * server does not offer is never required; a `x:write` the token holds covers
 * a `x:read` the app would ask for.
 */
fun missingScopes(tokenScopes: Collection<String>, catalogue: Set<String>): List<String> {
    val have = tokenScopes.toSet()
    return scopesToRequest(catalogue).filter { s ->
        s !in have && !(s.endsWith(":read") && s.removeSuffix(":read") + ":write" in have)
    }
}

/**
 * The sign-in client for a re-scope or re-auth: once signed in, it revokes the
 * old token by id BEFORE minting the new one, because the server caps tokens
 * per user (`MaxTokensPerUser` answers 409). A 404 (already gone) is fine; any
 * other failure stops the sign-in, so a live token is never silently left behind.
 */
class RevokeThenMintAuth(private val delegate: AuthApi, private val oldTokenId: Long) : AuthApi by delegate {
    override suspend fun mintToken(name: String): MintedToken {
        if (oldTokenId > 0) {
            try {
                delegate.revokeToken(oldTokenId)
            } catch (e: ApiException) {
                if (e.status != 404) throw e
            }
        }
        return delegate.mintToken(name)
    }
}
