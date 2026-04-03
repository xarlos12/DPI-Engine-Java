package dpi;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for RuleManager — IP/app/domain/port blocking, wildcards,
 * persistence.
 */
class RuleManagerTest {

    private RuleManager rm;

    @BeforeEach
    void setUp() {
        rm = new RuleManager();
    }

    // ========== IP blocking ==========

    @Test
    void testBlockAndCheckIP() {
        rm.blockIP("192.168.1.1");
        assertTrue(rm.isIPBlocked("192.168.1.1"));
        assertFalse(rm.isIPBlocked("192.168.1.2"));
    }

    @Test
    void testUnblockIP() {
        rm.blockIP("10.0.0.1");
        rm.unblockIP("10.0.0.1");
        assertFalse(rm.isIPBlocked("10.0.0.1"));
    }

    @Test
    void testGetBlockedIPs() {
        rm.blockIP("1.1.1.1");
        rm.blockIP("8.8.8.8");
        assertEquals(2, rm.getBlockedIPs().size());
    }

    // ========== App blocking ==========

    @Test
    void testBlockAndCheckApp() {
        rm.blockApp(AppType.YOUTUBE);
        assertTrue(rm.isAppBlocked(AppType.YOUTUBE));
        assertFalse(rm.isAppBlocked(AppType.FACEBOOK));
    }

    @Test
    void testUnblockApp() {
        rm.blockApp(AppType.NETFLIX);
        rm.unblockApp(AppType.NETFLIX);
        assertFalse(rm.isAppBlocked(AppType.NETFLIX));
    }

    @Test
    void testGetBlockedApps() {
        rm.blockApp(AppType.YOUTUBE);
        rm.blockApp(AppType.GOOGLE);
        assertEquals(2, rm.getBlockedApps().size());
    }

    // ========== Domain blocking ==========

    @Test
    void testBlockExactDomain() {
        rm.blockDomain("example.com");
        assertTrue(rm.isDomainBlocked("example.com"));
        assertFalse(rm.isDomainBlocked("other.com"));
    }

    @Test
    void testBlockWildcardDomain() {
        rm.blockDomain("*.facebook.com");
        assertTrue(rm.isDomainBlocked("www.facebook.com"));
        assertTrue(rm.isDomainBlocked("m.facebook.com"));
        assertTrue(rm.isDomainBlocked("facebook.com")); // bare domain matches
        assertFalse(rm.isDomainBlocked("facebook.org"));
    }

    @Test
    void testUnblockDomain() {
        rm.blockDomain("test.com");
        rm.unblockDomain("test.com");
        assertFalse(rm.isDomainBlocked("test.com"));
    }

    @Test
    void testUnblockWildcardDomain() {
        rm.blockDomain("*.example.com");
        rm.unblockDomain("*.example.com");
        assertFalse(rm.isDomainBlocked("www.example.com"));
    }

    @Test
    void testGetBlockedDomains() {
        rm.blockDomain("exact.com");
        rm.blockDomain("*.wild.com");
        assertEquals(2, rm.getBlockedDomains().size());
    }

    // ========== Port blocking ==========

    @Test
    void testBlockAndCheckPort() {
        rm.blockPort(443);
        assertTrue(rm.isPortBlocked(443));
        assertFalse(rm.isPortBlocked(80));
    }

    @Test
    void testUnblockPort() {
        rm.blockPort(8080);
        rm.unblockPort(8080);
        assertFalse(rm.isPortBlocked(8080));
    }

    // ========== Combined shouldBlock ==========

    @Test
    void testShouldBlock_IP() {
        rm.blockIP("10.0.0.5");
        RuleManager.BlockReason reason = rm.shouldBlock("10.0.0.5", 80, AppType.HTTP, "");
        assertNotNull(reason);
        assertEquals(RuleManager.BlockReasonType.IP, reason.type);
    }

    @Test
    void testShouldBlock_Port() {
        rm.blockPort(443);
        RuleManager.BlockReason reason = rm.shouldBlock("1.1.1.1", 443, AppType.HTTPS, "");
        assertNotNull(reason);
        assertEquals(RuleManager.BlockReasonType.PORT, reason.type);
    }

    @Test
    void testShouldBlock_App() {
        rm.blockApp(AppType.YOUTUBE);
        RuleManager.BlockReason reason = rm.shouldBlock("1.1.1.1", 443, AppType.YOUTUBE, "youtube.com");
        assertNotNull(reason);
        assertEquals(RuleManager.BlockReasonType.APP, reason.type);
    }

    @Test
    void testShouldBlock_Domain() {
        rm.blockDomain("*.evil.com");
        RuleManager.BlockReason reason = rm.shouldBlock("1.1.1.1", 80, AppType.HTTP, "malware.evil.com");
        assertNotNull(reason);
        assertEquals(RuleManager.BlockReasonType.DOMAIN, reason.type);
    }

    @Test
    void testShouldBlock_notBlocked() {
        RuleManager.BlockReason reason = rm.shouldBlock("1.1.1.1", 80, AppType.HTTP, "safe.com");
        assertNull(reason);
    }

    // ========== clearAll ==========

    @Test
    void testClearAll() {
        rm.blockIP("1.1.1.1");
        rm.blockApp(AppType.YOUTUBE);
        rm.blockDomain("test.com");
        rm.blockPort(443);

        rm.clearAll();

        assertFalse(rm.isIPBlocked("1.1.1.1"));
        assertFalse(rm.isAppBlocked(AppType.YOUTUBE));
        assertFalse(rm.isDomainBlocked("test.com"));
        assertFalse(rm.isPortBlocked(443));
    }

    // ========== Stats ==========

    @Test
    void testGetStats() {
        rm.blockIP("1.1.1.1");
        rm.blockIP("2.2.2.2");
        rm.blockApp(AppType.GOOGLE);
        rm.blockDomain("*.example.com");
        rm.blockPort(443);

        RuleManager.RuleStats stats = rm.getStats();
        assertEquals(2, stats.blockedIpCount);
        assertEquals(1, stats.blockedAppCount);
        assertEquals(1, stats.blockedDomainCount);
        assertEquals(1, stats.blockedPortCount);
    }

    // ========== Persistence ==========

    @Test
    void testSaveAndLoadRules() throws Exception {
        Path tempFile = Files.createTempFile("rules_test", ".txt");
        try {
            rm.blockIP("10.0.0.1");
            rm.blockApp(AppType.YOUTUBE);
            rm.blockDomain("example.com");
            rm.blockPort(443);

            assertTrue(rm.saveRules(tempFile.toString()));

            // Load into new manager
            RuleManager rm2 = new RuleManager();
            assertTrue(rm2.loadRules(tempFile.toString()));

            assertTrue(rm2.isIPBlocked("10.0.0.1"));
            assertTrue(rm2.isAppBlocked(AppType.YOUTUBE));
            assertTrue(rm2.isDomainBlocked("example.com"));
            assertTrue(rm2.isPortBlocked(443));
        } finally {
            Files.deleteIfExists(tempFile);
        }
    }

    @Test
    void testLoadRules_nonExistentFile() {
        assertFalse(rm.loadRules("/nonexistent/path/rules.txt"));
    }
}
