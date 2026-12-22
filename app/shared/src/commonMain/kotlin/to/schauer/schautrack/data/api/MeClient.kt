package to.schauer.schautrack.data.api

import to.schauer.schautrack.data.http.V1Http
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.MePatch
import to.schauer.schautrack.data.model.encodeBody

class MeClient(private val http: V1Http) : MeApi {
    override suspend fun me(): Me = http.decode(http.get(http.url("me")))

    override suspend fun patch(p: MePatch): Me =
        http.decode(http.send("PATCH", http.url("me"), encodeBody(p)))
}
