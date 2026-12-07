package app.dnsbypass.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class BlockedDomainRegistryTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private var now = 10_000L

    @Test
    fun persistsAcrossRestarts() {
        val file = tmp.newFile("blocked.json")
        val a = BlockedDomainRegistry(file, clock = { now })
        a.markBlocked("Blocked.Example.", "NXDOMAIN")
        a.addBlockPage("203.0.113.5")

        val b = BlockedDomainRegistry(file, clock = { now })
        b.load()
        assertTrue(b.isBlocked("blocked.example"))
        assertEquals("NXDOMAIN", b.all().single().reason)
        assertEquals(setOf("203.0.113.5"), b.learnedBlockPages())
    }

    @Test
    fun loadedDomainsAreRecheckedOnStartup() {
        val file = tmp.newFile("blocked.json")
        BlockedDomainRegistry(file, clock = { now }).markBlocked("blocked.example", "x")
        val b = BlockedDomainRegistry(file, clock = { now }).apply { load() }
        assertTrue("first claim after load succeeds", b.claimRecheck("blocked.example"))
        assertFalse(b.claimRecheck("blocked.example"))
    }

    @Test
    fun recheckIsRateLimitedToOncePerMinute() {
        val r = BlockedDomainRegistry(null, recheckIntervalMs = 60_000, clock = { now })
        r.markBlocked("blocked.example", "x")
        assertFalse(r.claimRecheck("blocked.example"))
        now += 59_999
        assertFalse(r.claimRecheck("blocked.example"))
        now += 1
        assertTrue(r.claimRecheck("blocked.example"))
        assertFalse(r.claimRecheck("blocked.example"))
        assertFalse("unknown domains are never rechecked", r.claimRecheck("other.example"))
    }

    @Test
    fun unblockAndClear() {
        val file = tmp.newFile("blocked.json")
        val r = BlockedDomainRegistry(file, clock = { now })
        var changes = 0
        r.addListener { changes++ }
        r.markBlocked("a.example", "x")
        r.markBlocked("a.example", "x again") // already known: no new change event
        r.markBlocked("b.example", "x")
        r.markUnblocked("a.example")
        assertFalse(r.isBlocked("a.example"))
        assertEquals(3, changes)
        r.clear()
        assertEquals(0, BlockedDomainRegistry(file).apply { load() }.size)
    }

    @Test
    fun corruptFileIsIgnored() {
        val file = tmp.newFile("blocked.json").apply { writeText("{not json") }
        val r = BlockedDomainRegistry(file).apply { load() }
        assertEquals(0, r.size)
    }
}
