package dpi;

import java.util.*;

/**
 * Manages blocking rules for the DPI engine.
 * Supports blocking by IP address, application type, and domain substring.
 *
 * Thread-safe (synchronized methods) for use in multi-threaded mode.
 */
public class BlockingRules {

    private final Set<Integer> blockedIps = new HashSet<>();
    private final Set<AppType> blockedApps = EnumSet.noneOf(AppType.class);
    private final List<String> blockedDomains = new ArrayList<>();
    private final Set<Integer> blockedPorts = new HashSet<>();

    /**
     * Block traffic from a source IP.
     */
    public synchronized void blockIP(String ip) {
        int addr = FiveTuple.parseIP(ip);
        blockedIps.add(addr);
        System.out.println("[Rules] Blocked IP: " + ip);
    }

    /**
     * Block traffic from a specific application.
     */
    public synchronized void blockApp(String app) {
        for (AppType type : AppType.values()) {
            if (type.getDisplayName().equalsIgnoreCase(app)) {
                blockedApps.add(type);
                System.out.println("[Rules] Blocked app: " + app);
                return;
            }
        }
        System.err.println("[Rules] Unknown app: " + app);
    }

    /**
     * Block traffic to a domain (substring match).
     */
    public synchronized void blockDomain(String domain) {
        blockedDomains.add(domain);
        System.out.println("[Rules] Blocked domain: " + domain);
    }

    /**
     * Block traffic to a specific destination port.
     */
    public synchronized void blockPort(int port) {
        blockedPorts.add(port);
        System.out.println("[Rules] Blocked port: " + port);
    }

    /**
     * Check if a packet should be blocked.
     */
    public synchronized boolean isBlocked(int srcIp, AppType app, String sni) {
        return isBlocked(srcIp, -1, app, sni);
    }

    /**
     * Check if a packet should be blocked (with port check).
     */
    public synchronized boolean isBlocked(int srcIp, int dstPort, AppType app, String sni) {
        if (blockedIps.contains(srcIp))
            return true;
        if (dstPort >= 0 && blockedPorts.contains(dstPort))
            return true;
        if (blockedApps.contains(app))
            return true;
        if (sni != null && !sni.isEmpty()) {
            for (String dom : blockedDomains) {
                if (sni.contains(dom))
                    return true;
            }
        }
        return false;
    }
}
