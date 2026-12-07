package app.dnsbypass.vpn

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.Log
import app.dnsbypass.net.IpPacket
import java.io.FileDescriptor

/**
 * Reads packets from the non-blocking TUN file descriptor on a dedicated thread and
 * writes replies back.
 *
 * The thread sleeps in poll(2) until a packet arrives, so an idle tunnel costs no
 * CPU. A self-pipe wakes it for shutdown: closing a TUN fd does not reliably unblock
 * a reader on every Android kernel.
 */
class PacketProcessor(
    private val tun: FileDescriptor,
    private val handler: (IpPacket) -> Unit,
) {
    private val wakePipe: Array<FileDescriptor> = Os.pipe()
    private val writeLock = Any()

    @Volatile
    private var running = true

    fun run() {
        val buf = ByteArray(MAX_PACKET)
        val tunPoll = StructPollfd().apply {
            fd = tun
            events = OsConstants.POLLIN.toShort()
        }
        val wakePoll = StructPollfd().apply {
            fd = wakePipe[0]
            events = OsConstants.POLLIN.toShort()
        }
        val fds = arrayOf(tunPoll, wakePoll)
        while (running) {
            tunPoll.revents = 0
            wakePoll.revents = 0
            try {
                Os.poll(fds, -1)
            } catch (e: ErrnoException) {
                if (e.errno == OsConstants.EINTR) continue
                throw e
            }
            if (!running || wakePoll.revents.toInt() != 0) break
            val rev = tunPoll.revents.toInt()
            if (rev and (OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL) != 0) {
                throw IllegalStateException("tunnel interface closed (revents=$rev)")
            }
            if (rev and OsConstants.POLLIN != 0) drain(buf)
        }
    }

    private fun drain(buf: ByteArray) {
        while (running) {
            val n = try {
                Os.read(tun, buf, 0, buf.size)
            } catch (e: ErrnoException) {
                if (e.errno == OsConstants.EAGAIN || e.errno == OsConstants.EINTR) return
                throw e
            }
            if (n <= 0) return
            val ip = IpPacket.parse(buf, n) ?: continue
            try {
                handler(ip)
            } catch (e: Exception) {
                Log.w(TAG, "packet handler failed", e)
            }
        }
    }

    /** Writes one packet to the tunnel. Silently dropped once stopped. */
    fun write(packet: ByteArray) {
        synchronized(writeLock) {
            if (!running) return
            try {
                Os.write(tun, packet, 0, packet.size)
            } catch (e: ErrnoException) {
                // Interface queue full or going down: drop; the client retries.
            } catch (e: java.io.InterruptedIOException) {
                // ignore
            }
        }
    }

    /** Stops the loop. After this returns no further writes reach the fd, so it can be closed. */
    fun stop() {
        synchronized(writeLock) { running = false }
        try {
            Os.write(wakePipe[1], byteArrayOf(1), 0, 1)
        } catch (e: Exception) {
            // already closed
        }
    }

    /** Releases the wake pipe. Call only after the reader thread has exited. */
    fun release() {
        wakePipe.forEach { runCatching { Os.close(it) } }
    }

    companion object {
        private const val TAG = "PacketProcessor"
        private const val MAX_PACKET = 32767
    }
}
