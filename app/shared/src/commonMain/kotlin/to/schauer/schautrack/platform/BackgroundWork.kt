package to.schauer.schautrack.platform

/**
 * Asks the OS for time to finish a write the app started while leaving the foreground;
 * the returned function ends that request (call it once the write is done). iOS suspends
 * a backgrounded app almost at once, so a note saved on stop was lost on a swipe-away;
 * Android keeps the process alive through onStop anyway, so it needs nothing.
 */
expect fun beginBackgroundWork(): () -> Unit
