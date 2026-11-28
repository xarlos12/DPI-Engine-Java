package dpi.api;

import com.fasterxml.jackson.databind.ObjectMapper;
import dpi.*;
import io.javalin.Javalin;
import io.javalin.http.staticfiles.Location;

import java.util.*;
import java.util.concurrent.*;

/**
 * DPI Engine Web Server.
 *
 * This is an analyzer and policy simulator — it does NOT block live traffic.
 * Stateless: uploads are processed in memory and not stored.
 */
public class DpiServer {

    static final ObjectMapper mapper = new ObjectMapper();
    static final List<Map<String, Object>> PRESETS = List.of(
        preset("school",  "School Network",   "YouTube", "TikTok", "Instagram", "Discord"),
        preset("office",  "Office Network",   "Netflix", "Spotify", "TikTok", "Instagram"),
        preset("strict",  "Strict Filtering", "YouTube", "TikTok", "Instagram", "Discord",
                "Netflix", "Spotify", "Twitter/X", "Facebook", "WhatsApp")
    );

    public static void main(String[] args) {
        ServerConfig config = new ServerConfig();
        Javalin app = createApp(config);
        app.start(config.port);
        System.out.println("[DpiServer] Running at http://localhost:" + config.port);
    }

    public static Javalin createApp(ServerConfig config) {
        Objects.requireNonNull(config, "config");
        SampleGenerator.generateAll();

        Semaphore semaphore = new Semaphore(config.maxConcurrent);
        Map<String, RateBucket> rateBuckets = new ConcurrentHashMap<>();
        Map<String, DownloadEntry> downloads = new ConcurrentHashMap<>();
        ExecutorService executor = Executors.newCachedThreadPool();

        Javalin app = Javalin.create(javalinConfig -> {
            javalinConfig.staticFiles.add(sf -> {
                sf.hostedPath = "/";
                sf.directory  = "/public";
                sf.location   = Location.CLASSPATH;
            });
            javalinConfig.spaRoot.addFile("/", "/public/index.html", Location.CLASSPATH);
            javalinConfig.showJavalinBanner = false;
        });
        app.events(events -> events.serverStopping(executor::shutdownNow));

        // Security headers
        app.before(ctx -> {
            ctx.header("X-Content-Type-Options", "nosniff");
            ctx.header("X-Frame-Options", "DENY");
            ctx.header("Referrer-Policy", "strict-origin-when-cross-origin");
            if (!config.corsOrigin.isEmpty()) {
                ctx.header("Access-Control-Allow-Origin", config.corsOrigin);
                ctx.header("Access-Control-Allow-Headers", "Content-Type");
            }
        });

        // Rate limiting
        app.before("/api/*", ctx -> {
            String ip = ctx.ip();
            if (!rateBuckets.computeIfAbsent(ip, k -> new RateBucket(config.rateLimitRpm)).tryConsume()) {
                ctx.status(429).json(Map.of("error", "Rate limit exceeded — try again later"));
                ctx.skipRemainingHandlers();
            }
        });

        app.get("/api/health", ctx ->
            ctx.json(Map.of("status", "ok", "version", "2.0.0")));

        app.get("/api/apps", ctx -> {
            List<Map<String, String>> apps = new ArrayList<>();
            for (AppType t : AppType.values()) {
                if (t == AppType.UNKNOWN || t == AppType.HTTP || t == AppType.HTTPS
                        || t == AppType.TLS || t == AppType.DNS || t == AppType.QUIC) continue;
                apps.add(Map.of("id", t.name(), "name", t.getDisplayName()));
            }
            ctx.json(apps);
        });

        app.get("/api/presets", ctx -> ctx.json(PRESETS));
        app.get("/api/samples", ctx -> ctx.json(SampleGenerator.getSampleList()));

        app.post("/api/analyze", ctx -> {
            long startMs = System.currentTimeMillis();

            if (!semaphore.tryAcquire()) {
                ctx.status(429).json(Map.of("error", "Server busy — please try again shortly"));
                return;
            }

            try {
                String rulesJson = ctx.formParam("rules");
                RulesRequest rules = (rulesJson != null && !rulesJson.isBlank())
                        ? mapper.readValue(rulesJson, RulesRequest.class)
                        : new RulesRequest();

                byte[] pcapBytes;
                String sampleId = ctx.formParam("sampleId");

                if (sampleId != null && !sampleId.isBlank()) {
                    pcapBytes = SampleGenerator.getSampleBytes(sampleId);
                    if (pcapBytes == null) {
                        ctx.status(422).json(Map.of("error", "Unknown sampleId"));
                        return;
                    }
                } else {
                    var upload = ctx.uploadedFile("file");
                    if (upload == null) {
                        ctx.status(422).json(Map.of("error", "No file or sampleId provided"));
                        return;
                    }
                    String fname = upload.filename().toLowerCase();
                    if (!fname.endsWith(".pcap") && !fname.endsWith(".cap")) {
                        ctx.status(415).json(Map.of("error", "Only .pcap files are accepted"));
                        return;
                    }
                    if (upload.size() > config.maxUploadBytes) {
                        ctx.status(413).json(Map.of("error",
                                "File too large (max " + (config.maxUploadBytes / 1024 / 1024) + " MB)"));
                        return;
                    }
                    pcapBytes = upload.content().readAllBytes();
                }

                if (!isValidPcapMagic(pcapBytes)) {
                    ctx.status(422).json(Map.of("error", "Not a valid pcap file (bad magic number)"));
                    return;
                }

                AnalysisJobResult jobResult;
                Future<AnalysisJobResult> future = executor.submit(() -> runAnalysis(pcapBytes, rules, startMs));
                try {
                    jobResult = future.get(config.jobTimeoutMs, TimeUnit.MILLISECONDS);
                } catch (TimeoutException e) {
                    future.cancel(true);
                    ctx.status(504).json(Map.of("error",
                            "Analysis timed out after " + (config.jobTimeoutMs / 1000) + "s"));
                    return;
                } catch (ExecutionException e) {
                    Throwable cause = e.getCause();
                    String msg = cause != null ? sanitize(cause.getMessage()) : "analysis failed";
                    ctx.status(422).json(Map.of("error", msg));
                    return;
                }

                AnalysisResult result = jobResult.result();
                result.appliedRules = rules.toMap();

                String downloadId = UUID.randomUUID().toString();
                pruneDownloads(downloads, config.downloadTtlMs);
                if (downloads.size() < config.downloadMax) {
                    downloads.put(downloadId,
                            new DownloadEntry(jobResult.filteredPcap(), System.currentTimeMillis()));
                }
                result.downloadId = downloadId;

                ctx.json(result);

            } catch (Exception e) {
                ctx.status(500).json(Map.of("error", "Internal error: " + sanitize(e.getMessage())));
            } finally {
                semaphore.release();
            }
        });

        app.get("/api/download/{id}", ctx -> {
            String id = ctx.pathParam("id");
            DownloadEntry entry = downloads.get(id);
            if (entry == null || System.currentTimeMillis() - entry.createdMs() > config.downloadTtlMs) {
                downloads.remove(id);
                ctx.status(404).json(Map.of("error", "Download not found or expired (10-min TTL)"));
                return;
            }
            ctx.contentType("application/vnd.tcpdump.pcap");
            ctx.header("Content-Disposition", "attachment; filename=\"filtered.pcap\"");
            ctx.result(entry.data());
        });

        app.exception(Exception.class, (e, ctx) ->
            ctx.status(500).json(Map.of("error", "Internal server error")));

        return app;
    }

    static AnalysisJobResult runAnalysis(byte[] pcapBytes, RulesRequest rules, long startMs) throws Exception {
        ModularDPIEngine.Config cfg = new ModularDPIEngine.Config();
        cfg.numLoadBalancers = 1;
        cfg.fpsPerLb = 2;
        ModularDPIEngine engine = new ModularDPIEngine(cfg);
        engine.initialize();

        for (String app : rules.blockApps) engine.blockApp(app);
        for (String domain : rules.blockDomains) engine.blockDomain(domain);
        for (int port : rules.blockPorts) engine.blockPort(port);
        for (String ip : rules.blockIps) engine.blockIP(ip);

        AnalysisResult result = engine.processBytes(pcapBytes, startMs);
        byte[] filteredPcap = engine.getFilteredPcap();
        return new AnalysisJobResult(result, filteredPcap);
    }

    static boolean isValidPcapMagic(byte[] data) {
        if (data.length < 4) return false;
        int magic = (data[0] & 0xFF) | ((data[1] & 0xFF) << 8)
                  | ((data[2] & 0xFF) << 16) | ((data[3] & 0xFF) << 24);
        return magic == 0xa1b2c3d4 || magic == 0xd4c3b2a1;
    }

    static String sanitize(String msg) {
        if (msg == null) return "unknown error";
        return msg.replaceAll("[\\r\\n].*", "").substring(0, Math.min(msg.length(), 300));
    }

    static void pruneDownloads(Map<String, DownloadEntry> downloads, long ttlMs) {
        long now = System.currentTimeMillis();
        downloads.entrySet().removeIf(entry -> now - entry.getValue().createdMs() > ttlMs);
    }

    @SafeVarargs
    static Map<String, Object> preset(String id, String name, String... apps) {
        return Map.of("id", id, "name", name, "blockApps", List.of(apps));
    }

    static int intEnv(String key, int defaultValue) {
        try {
            String value = System.getenv(key);
            return value != null ? Integer.parseInt(value) : defaultValue;
        } catch (Exception e) {
            return defaultValue;
        }
    }

    static String strEnv(String key, String defaultValue) {
        String value = System.getenv(key);
        return value != null ? value : defaultValue;
    }

    record AnalysisJobResult(AnalysisResult result, byte[] filteredPcap) {}
    record DownloadEntry(byte[] data, long createdMs) {}

    public static class ServerConfig {
        public int maxUploadBytes = intEnv("MAX_UPLOAD_MB", 10) * 1024 * 1024;
        public int maxConcurrent = intEnv("MAX_CONCURRENT", 2);
        public long jobTimeoutMs = intEnv("JOB_TIMEOUT_SEC", 20) * 1000L;
        public int rateLimitRpm = intEnv("RATE_LIMIT_RPM", 20);
        public int downloadMax = intEnv("DOWNLOAD_MAX", 50);
        public long downloadTtlMs = 10 * 60 * 1000L;
        public String corsOrigin = strEnv("CORS_ORIGIN", "");
        public int port = intEnv("PORT", 8080);
    }

    public static class RulesRequest {
        public List<String> blockApps = new ArrayList<>();
        public List<String> blockDomains = new ArrayList<>();
        public List<Integer> blockPorts = new ArrayList<>();
        public List<String> blockIps = new ArrayList<>();

        Map<String, Object> toMap() {
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("blockApps", blockApps);
            result.put("blockDomains", blockDomains);
            result.put("blockPorts", blockPorts);
            result.put("blockIps", blockIps);
            return result;
        }
    }

    static class RateBucket {
        private final int capacity;
        private double tokens;
        private long lastMs = System.currentTimeMillis();

        RateBucket(int perMinute) {
            this.capacity = perMinute;
            this.tokens = perMinute;
        }

        synchronized boolean tryConsume() {
            long now = System.currentTimeMillis();
            tokens = Math.min(capacity, tokens + (now - lastMs) / 60_000.0 * capacity);
            lastMs = now;
            if (tokens >= 1) {
                tokens--;
                return true;
            }
            return false;
        }
    }
}
