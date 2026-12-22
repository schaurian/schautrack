package to.schauer.schautrack.platform

import platform.UIKit.UIApplication
import platform.UIKit.UIBackgroundTaskInvalid

actual fun beginBackgroundWork(): () -> Unit {
    val app = UIApplication.sharedApplication
    var id = UIBackgroundTaskInvalid
    val end = {
        if (id != UIBackgroundTaskInvalid) {
            app.endBackgroundTask(id)
            id = UIBackgroundTaskInvalid
        }
    }
    id = app.beginBackgroundTaskWithExpirationHandler { end() }
    return end
}
