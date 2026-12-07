package to.schauer.schautrack.data.sys

import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.allocArrayOf
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.usePinned
import platform.Foundation.NSData
import platform.Foundation.NSString
import platform.Foundation.NSUTF8StringEncoding
import platform.Foundation.create
import platform.Foundation.dataUsingEncoding
import platform.posix.memcpy

@OptIn(ExperimentalForeignApi::class)
fun ByteArray.toNSData(): NSData =
    if (isEmpty()) NSData() else memScoped { NSData.create(bytes = allocArrayOf(this@toNSData), length = size.toULong()) }

@OptIn(ExperimentalForeignApi::class)
fun NSData.toByteArray(): ByteArray {
    val n = length.toInt()
    val out = ByteArray(n)
    if (n > 0) out.usePinned { memcpy(it.addressOf(0), bytes, length) }
    return out
}

@OptIn(BetaInteropApi::class)
@Suppress("CAST_NEVER_SUCCEEDS")
fun String.toNSData(): NSData = (this as NSString).dataUsingEncoding(NSUTF8StringEncoding) ?: NSData()

@OptIn(BetaInteropApi::class)
fun NSData.decodeUtf8(): String? = NSString.create(data = this, encoding = NSUTF8StringEncoding) as String?
