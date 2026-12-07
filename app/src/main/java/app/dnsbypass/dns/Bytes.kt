package app.dnsbypass.dns

import java.io.ByteArrayOutputStream

// Big-endian helpers shared by the DNS and packet code.

internal fun u8(b: ByteArray, off: Int): Int = b[off].toInt() and 0xFF

internal fun u16(b: ByteArray, off: Int): Int = (u8(b, off) shl 8) or u8(b, off + 1)

internal fun u32(b: ByteArray, off: Int): Long =
    (u8(b, off).toLong() shl 24) or (u8(b, off + 1).toLong() shl 16) or
        (u8(b, off + 2).toLong() shl 8) or u8(b, off + 3).toLong()

internal fun putU16(b: ByteArray, off: Int, v: Int) {
    b[off] = (v ushr 8).toByte()
    b[off + 1] = v.toByte()
}

internal fun putU32(b: ByteArray, off: Int, v: Long) {
    b[off] = (v ushr 24).toByte()
    b[off + 1] = (v ushr 16).toByte()
    b[off + 2] = (v ushr 8).toByte()
    b[off + 3] = v.toByte()
}

internal fun ByteArrayOutputStream.writeU16(v: Int) {
    write((v ushr 8) and 0xFF)
    write(v and 0xFF)
}
