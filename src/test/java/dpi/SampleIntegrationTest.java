package dpi;

import dpi.api.SampleGenerator;
import org.junit.jupiter.api.*;
import static org.junit.jupiter.api.Assertions.*;
import java.util.*;

/**
 * Integration tests: analyze each sample with and without rules.
 * Asserts blocked counts are non-zero when rules match,
 * and that applying a rule never increases forwarded packets.
 */
class SampleIntegrationTest {

    @BeforeAll
    static void setup() {
        dpi.api.SampleGenerator.generateAll();
    }

    @Test
    void schoolSample_noRules_hasFlows() throws Exception {
        byte[] pcap = SampleGenerator.getSampleBytes("school");
        assertNotNull(pcap, "school sample should exist");

        AnalysisResult result = analyze(pcap, List.of(), List.of(), List.of(), List.of());
        assertTrue(result.summary.totalPackets > 0, "Should have packets");
        assertTrue(result.summary.totalFlows > 0, "Should have flows");
        assertEquals(0, result.summary.droppedPackets, "No rules — nothing should be dropped");
    }

    @Test
    void schoolSample_withYouTubeRule_blocksPackets() throws Exception {
        byte[] pcap = SampleGenerator.getSampleBytes("school");

        AnalysisResult noRules = analyze(pcap, List.of(), List.of(), List.of(), List.of());
        AnalysisResult withRule = analyze(pcap, List.of("YouTube"), List.of(), List.of(), List.of());

        assertTrue(withRule.summary.droppedPackets > 0,
                "Should have blocked packets when YouTube is blocked");
        assertTrue(withRule.summary.forwardedPackets <= noRules.summary.forwardedPackets,
                "Blocking a rule must NOT increase forwarded count");
    }

    @Test
    void officeSample_withNetflixRule_blocksPackets() throws Exception {
        byte[] pcap = SampleGenerator.getSampleBytes("office");

        AnalysisResult noRules = analyze(pcap, List.of(), List.of(), List.of(), List.of());
        AnalysisResult withRule = analyze(pcap, List.of("Netflix"), List.of(), List.of(), List.of());

        assertTrue(withRule.summary.droppedPackets > 0,
                "Should have blocked packets when Netflix is blocked");
        assertTrue(withRule.summary.forwardedPackets <= noRules.summary.forwardedPackets,
                "Applying a rule must not increase forwarded packets");
    }

    @Test
    void homeSample_noRules_classifiesApps() throws Exception {
        byte[] pcap = SampleGenerator.getSampleBytes("home");

        AnalysisResult result = analyze(pcap, List.of(), List.of(), List.of(), List.of());
        assertTrue(result.summary.classifiedFlows > 0, "Should have classified flows");
        // Should recognise at least Google or YouTube
        boolean hasKnownApp = result.apps.stream()
                .anyMatch(a -> !a.app.equals("Unknown") && !a.app.equals("HTTPS"));
        assertTrue(hasKnownApp, "Should classify at least one known app");
    }

    @Test
    void applyingRuleNeverIncreasesForwarded_allSamples() throws Exception {
        for (String sampleId : List.of("school", "office", "home")) {
            byte[] pcap = SampleGenerator.getSampleBytes(sampleId);
            AnalysisResult noRules = analyze(pcap, List.of(), List.of(), List.of(), List.of());
            AnalysisResult withRule = analyze(pcap, List.of("YouTube", "Netflix"), List.of(), List.of(), List.of());

            long protocolPackets = noRules.summary.tcpPackets + noRules.summary.udpPackets;
            assertEquals(protocolPackets,
                    noRules.summary.forwardedPackets + noRules.summary.droppedPackets,
                    "[" + sampleId + "] No-rule analysis lost packets");
            assertEquals(protocolPackets,
                    withRule.summary.forwardedPackets + withRule.summary.droppedPackets,
                    "[" + sampleId + "] Rule analysis lost packets");
            assertTrue(withRule.summary.forwardedPackets <= noRules.summary.forwardedPackets,
                    "[" + sampleId + "] Applying rules increased forwarded packets — invariant violated");
        }
    }

    // ---- Helper ----

    static AnalysisResult analyze(byte[] pcap, List<String> blockApps,
                                   List<String> blockDomains, List<Integer> blockPorts,
                                   List<String> blockIps) throws Exception {
        ModularDPIEngine.Config cfg = new ModularDPIEngine.Config();
        cfg.numLoadBalancers = 1;
        cfg.fpsPerLb = 2;
        ModularDPIEngine engine = new ModularDPIEngine(cfg);
        engine.initialize();

        for (String a : blockApps)   engine.blockApp(a);
        for (String d : blockDomains) engine.blockDomain(d);
        for (int p   : blockPorts)   engine.blockPort(p);
        for (String i : blockIps)    engine.blockIP(i);

        return engine.processBytes(pcap, System.currentTimeMillis());
    }
}
