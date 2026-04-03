package dpi;

import java.util.*;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.io.*;

/**
 * Rule Manager — manages blocking/filtering rules.
 * 
 * Port of rule_manager.h/.cpp
 * 
 * Rules can be:
 * 1. IP-based: Block specific source IPs
 * 2. App-based: Block specific applications (detected via SNI)
 * 3. Domain-based: Block specific domains (supports wildcards)
 * 4. Port-based: Block specific destination ports
 * 
 * All operations are thread-safe using ReadWriteLocks
 * (C++ equivalent: std::shared_mutex).
 */
public class RuleManager {

    // --- Thread-safe containers with read-write locks ---

    private final ReadWriteLock ipLock = new ReentrantReadWriteLock();
    private final Set<String> blockedIps = new HashSet<>();

    private final ReadWriteLock appLock = new ReentrantReadWriteLock();
    private final Set<AppType> blockedApps = new HashSet<>();

    private final ReadWriteLock domainLock = new ReentrantReadWriteLock();
    private final Set<String> blockedDomains = new HashSet<>();
    private final List<String> domainPatterns = new ArrayList<>(); // For wildcard matching

    private final ReadWriteLock portLock = new ReentrantReadWriteLock();
    private final Set<Integer> blockedPorts = new HashSet<>();

    // ========== IP Blocking ==========

    public void blockIP(String ip) {
        ipLock.writeLock().lock();
        try {
            blockedIps.add(ip);
        } finally {
            ipLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Blocked IP: " + ip);
    }

    public void unblockIP(String ip) {
        ipLock.writeLock().lock();
        try {
            blockedIps.remove(ip);
        } finally {
            ipLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Unblocked IP: " + ip);
    }

    public boolean isIPBlocked(String ip) {
        ipLock.readLock().lock();
        try {
            return blockedIps.contains(ip);
        } finally {
            ipLock.readLock().unlock();
        }
    }

    public List<String> getBlockedIPs() {
        ipLock.readLock().lock();
        try {
            return new ArrayList<>(blockedIps);
        } finally {
            ipLock.readLock().unlock();
        }
    }

    // ========== Application Blocking ==========

    public void blockApp(AppType app) {
        appLock.writeLock().lock();
        try {
            blockedApps.add(app);
        } finally {
            appLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Blocked app: " + app);
    }

    public void unblockApp(AppType app) {
        appLock.writeLock().lock();
        try {
            blockedApps.remove(app);
        } finally {
            appLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Unblocked app: " + app);
    }

    public boolean isAppBlocked(AppType app) {
        appLock.readLock().lock();
        try {
            return blockedApps.contains(app);
        } finally {
            appLock.readLock().unlock();
        }
    }

    public List<AppType> getBlockedApps() {
        appLock.readLock().lock();
        try {
            return new ArrayList<>(blockedApps);
        } finally {
            appLock.readLock().unlock();
        }
    }

    // ========== Domain Blocking ==========

    public void blockDomain(String domain) {
        domainLock.writeLock().lock();
        try {
            if (domain.contains("*")) {
                domainPatterns.add(domain);
            } else {
                blockedDomains.add(domain);
            }
        } finally {
            domainLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Blocked domain: " + domain);
    }

    public void unblockDomain(String domain) {
        domainLock.writeLock().lock();
        try {
            if (domain.contains("*")) {
                domainPatterns.remove(domain);
            } else {
                blockedDomains.remove(domain);
            }
        } finally {
            domainLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Unblocked domain: " + domain);
    }

    /**
     * Check if domain matches any block rule (exact or wildcard).
     */
    public boolean isDomainBlocked(String domain) {
        domainLock.readLock().lock();
        try {
            // Check exact match
            if (blockedDomains.contains(domain))
                return true;

            // Check wildcard patterns
            String lowerDomain = domain.toLowerCase();
            for (String pattern : domainPatterns) {
                if (domainMatchesPattern(lowerDomain, pattern.toLowerCase())) {
                    return true;
                }
            }
            return false;
        } finally {
            domainLock.readLock().unlock();
        }
    }

    public List<String> getBlockedDomains() {
        domainLock.readLock().lock();
        try {
            List<String> result = new ArrayList<>(blockedDomains);
            result.addAll(domainPatterns);
            return result;
        } finally {
            domainLock.readLock().unlock();
        }
    }

    // ========== Port Blocking ==========

    public void blockPort(int port) {
        portLock.writeLock().lock();
        try {
            blockedPorts.add(port);
        } finally {
            portLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Blocked port: " + port);
    }

    public void unblockPort(int port) {
        portLock.writeLock().lock();
        try {
            blockedPorts.remove(port);
        } finally {
            portLock.writeLock().unlock();
        }
    }

    public boolean isPortBlocked(int port) {
        portLock.readLock().lock();
        try {
            return blockedPorts.contains(port);
        } finally {
            portLock.readLock().unlock();
        }
    }

    // ========== Combined Check ==========

    /** Block reason types. */
    public enum BlockReasonType {
        IP, APP, DOMAIN, PORT
    }

    /** Block reason — returned when a packet matches a rule. */
    public static class BlockReason {
        public final BlockReasonType type;
        public final String detail;

        public BlockReason(BlockReasonType type, String detail) {
            this.type = type;
            this.detail = detail;
        }
    }

    /**
     * Check if a packet/connection should be blocked based on all rules.
     * 
     * @return BlockReason if blocked, null if allowed
     */
    public BlockReason shouldBlock(String srcIp, int dstPort, AppType app, String domain) {
        // Check IP first (most specific)
        if (isIPBlocked(srcIp)) {
            return new BlockReason(BlockReasonType.IP, srcIp);
        }

        // Check port
        if (isPortBlocked(dstPort)) {
            return new BlockReason(BlockReasonType.PORT, String.valueOf(dstPort));
        }

        // Check app
        if (isAppBlocked(app)) {
            return new BlockReason(BlockReasonType.APP, app.toString());
        }

        // Check domain
        if (domain != null && !domain.isEmpty() && isDomainBlocked(domain)) {
            return new BlockReason(BlockReasonType.DOMAIN, domain);
        }

        return null; // Not blocked
    }

    // ========== Rule Persistence ==========

    /**
     * Save rules to file.
     */
    public boolean saveRules(String filename) {
        try (PrintWriter writer = new PrintWriter(new FileWriter(filename))) {
            writer.println("[BLOCKED_IPS]");
            for (String ip : getBlockedIPs()) {
                writer.println(ip);
            }

            writer.println("\n[BLOCKED_APPS]");
            for (AppType app : getBlockedApps()) {
                writer.println(app.toString());
            }

            writer.println("\n[BLOCKED_DOMAINS]");
            for (String domain : getBlockedDomains()) {
                writer.println(domain);
            }

            writer.println("\n[BLOCKED_PORTS]");
            portLock.readLock().lock();
            try {
                for (int port : blockedPorts) {
                    writer.println(port);
                }
            } finally {
                portLock.readLock().unlock();
            }

            System.out.println("[RuleManager] Rules saved to: " + filename);
            return true;
        } catch (IOException e) {
            System.err.println("[RuleManager] Error saving rules: " + e.getMessage());
            return false;
        }
    }

    /**
     * Load rules from file.
     */
    public boolean loadRules(String filename) {
        try (BufferedReader reader = new BufferedReader(new FileReader(filename))) {
            String line;
            String currentSection = "";

            while ((line = reader.readLine()) != null) {
                if (line.isEmpty())
                    continue;

                if (line.startsWith("[")) {
                    currentSection = line;
                    continue;
                }

                switch (currentSection) {
                    case "[BLOCKED_IPS]":
                        blockIP(line);
                        break;
                    case "[BLOCKED_APPS]":
                        AppType app = AppType.fromString(line);
                        if (app != AppType.UNKNOWN)
                            blockApp(app);
                        break;
                    case "[BLOCKED_DOMAINS]":
                        blockDomain(line);
                        break;
                    case "[BLOCKED_PORTS]":
                        try {
                            blockPort(Integer.parseInt(line.trim()));
                        } catch (NumberFormatException ignored) {
                        }
                        break;
                }
            }

            System.out.println("[RuleManager] Rules loaded from: " + filename);
            return true;
        } catch (IOException e) {
            System.err.println("[RuleManager] Error loading rules: " + e.getMessage());
            return false;
        }
    }

    /** Clear all rules. */
    public void clearAll() {
        ipLock.writeLock().lock();
        try {
            blockedIps.clear();
        } finally {
            ipLock.writeLock().unlock();
        }
        appLock.writeLock().lock();
        try {
            blockedApps.clear();
        } finally {
            appLock.writeLock().unlock();
        }
        domainLock.writeLock().lock();
        try {
            blockedDomains.clear();
            domainPatterns.clear();
        } finally {
            domainLock.writeLock().unlock();
        }
        portLock.writeLock().lock();
        try {
            blockedPorts.clear();
        } finally {
            portLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] All rules cleared");
    }

    // ========== Statistics ==========

    public static class RuleStats {
        public int blockedIpCount;
        public int blockedAppCount;
        public int blockedDomainCount;
        public int blockedPortCount;
    }

    public RuleStats getStats() {
        RuleStats stats = new RuleStats();
        ipLock.readLock().lock();
        try {
            stats.blockedIpCount = blockedIps.size();
        } finally {
            ipLock.readLock().unlock();
        }
        appLock.readLock().lock();
        try {
            stats.blockedAppCount = blockedApps.size();
        } finally {
            appLock.readLock().unlock();
        }
        domainLock.readLock().lock();
        try {
            stats.blockedDomainCount = blockedDomains.size() + domainPatterns.size();
        } finally {
            domainLock.readLock().unlock();
        }
        portLock.readLock().lock();
        try {
            stats.blockedPortCount = blockedPorts.size();
        } finally {
            portLock.readLock().unlock();
        }
        return stats;
    }

    // ========== Private helpers ==========

    /**
     * Check if domain matches a wildcard pattern.
     * Supports *.example.com matching sub.example.com and example.com.
     */
    private static boolean domainMatchesPattern(String domain, String pattern) {
        if (pattern.length() >= 2 && pattern.charAt(0) == '*' && pattern.charAt(1) == '.') {
            String suffix = pattern.substring(1); // .example.com

            // Check if domain ends with the suffix
            if (domain.endsWith(suffix))
                return true;

            // Also match bare domain (example.com matches *.example.com)
            if (domain.equals(pattern.substring(2)))
                return true;
        }
        return false;
    }
}
