package dpi.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.javalin.Javalin;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * API tests for DpiServer:
 *  - Health, apps, presets, samples endpoints
 *  - JSON schema of /api/analyze
 *  - Upload size limit (413)
 *  - Unsupported extension (415)
 *  - Rate limit (429)
 *  - Concurrent busy limit (429)
 *  - Download TTL expiration (404)
 */
class DpiServerTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final HttpClient CLIENT = HttpClient.newHttpClient();

    private static HttpRequest multipartRequest(String url, String boundary, String fieldName,
                                              String filename, byte[] content, String rulesJson) {
        List<byte[]> parts = new ArrayList<>();
        if (fieldName.equals("file")) {
            parts.add(("--" + boundary + "\r\n" +
                    "Content-Disposition: form-data; name=\"file\"; filename=\"" + filename + "\"\r\n" +
                    "Content-Type: application/octet-stream\r\n\r\n").getBytes(StandardCharsets.UTF_8));
            parts.add(content);
            parts.add("\r\n".getBytes(StandardCharsets.UTF_8));
        } else {
            parts.add(("--" + boundary + "\r\n" +
                    "Content-Disposition: form-data; name=\"" + fieldName + "\"\r\n\r\n" +
                    new String(content, StandardCharsets.UTF_8) + "\r\n").getBytes(StandardCharsets.UTF_8));
        }
        if (rulesJson != null) {
            parts.add(("--" + boundary + "\r\n" +
                    "Content-Disposition: form-data; name=\"rules\"\r\n\r\n" +
                    rulesJson + "\r\n").getBytes(StandardCharsets.UTF_8));
        }
        parts.add(("--" + boundary + "--\r\n").getBytes(StandardCharsets.UTF_8));

        int totalLen = parts.stream().mapToInt(p -> p.length).sum();
        byte[] body = new byte[totalLen];
        int offset = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, body, offset, p.length);
            offset += p.length;
        }

        return HttpRequest.newBuilder()
                .uri(URI.create(url))
                .header("Content-Type", "multipart/form-data; boundary=" + boundary)
                .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                .build();
    }

    @Test
    void endpointsAndAnalyzeJsonSchema() throws Exception {
        Javalin app = DpiServer.createApp(new DpiServer.ServerConfig());
        app.start(0);
        String base = "http://localhost:" + app.port();
        try {
            // Health
            var health = CLIENT.send(HttpRequest.newBuilder(URI.create(base + "/api/health")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, health.statusCode());
            assertEquals("ok", MAPPER.readTree(health.body()).get("status").asText());
            assertEquals("nosniff", health.headers().firstValue("X-Content-Type-Options").orElse(""));

            // Analyze school sample with YouTube blocked
            var req = multipartRequest(base + "/api/analyze", "----boundary1", "sampleId",
                    null, "school".getBytes(StandardCharsets.UTF_8),
                    "{\"blockApps\":[\"YouTube\"],\"blockDomains\":[],\"blockPorts\":[],\"blockIps\":[]}");
            var res = CLIENT.send(req, HttpResponse.BodyHandlers.ofString());
            assertEquals(200, res.statusCode());

            JsonNode json = MAPPER.readTree(res.body());
            assertTrue(json.has("summary"));
            assertTrue(json.get("summary").has("totalPackets"));
            assertTrue(json.get("summary").has("droppedPackets"));
            assertTrue(json.get("summary").get("droppedPackets").asLong() > 0);
            assertTrue(json.has("apps"));
            assertTrue(json.has("domains"));
            assertTrue(json.has("flows"));
            assertTrue(json.has("events"));
            assertTrue(json.has("appliedRules"));
            assertTrue(json.has("downloadId"));
            assertTrue(json.has("notes"));

            // Download filtered PCAP
            String dlId = json.get("downloadId").asText();
            var dl = CLIENT.send(HttpRequest.newBuilder(URI.create(base + "/api/download/" + dlId)).GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray());
            assertEquals(200, dl.statusCode());
            assertTrue(DpiServer.isValidPcapMagic(dl.body()));
        } finally {
            app.stop();
        }
    }

    @Test
    void sizeLimitReturns413AndBadExtensionReturns415() throws Exception {
        DpiServer.ServerConfig cfg = new DpiServer.ServerConfig();
        cfg.maxUploadBytes = 100; // 100 bytes limit for test
        Javalin app = DpiServer.createApp(cfg);
        app.start(0);
        String base = "http://localhost:" + app.port();
        try {
            // 413: file > 100 bytes
            byte[] big = new byte[200];
            var req413 = multipartRequest(base + "/api/analyze", "----b413", "file", "test.pcap", big, null);
            var res413 = CLIENT.send(req413, HttpResponse.BodyHandlers.ofString());
            assertEquals(413, res413.statusCode());
            assertTrue(MAPPER.readTree(res413.body()).has("error"));

            // 415: wrong extension
            var req415 = multipartRequest(base + "/api/analyze", "----b415", "file", "test.txt", new byte[30], null);
            var res415 = CLIENT.send(req415, HttpResponse.BodyHandlers.ofString());
            assertEquals(415, res415.statusCode());
            assertTrue(MAPPER.readTree(res415.body()).has("error"));
        } finally {
            app.stop();
        }
    }

    @Test
    void rateLimitReturns429() throws Exception {
        DpiServer.ServerConfig cfg = new DpiServer.ServerConfig();
        cfg.rateLimitRpm = 2;
        Javalin app = DpiServer.createApp(cfg);
        app.start(0);
        String base = "http://localhost:" + app.port();
        try {
            var r1 = CLIENT.send(HttpRequest.newBuilder(URI.create(base + "/api/health")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            var r2 = CLIENT.send(HttpRequest.newBuilder(URI.create(base + "/api/health")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            var r3 = CLIENT.send(HttpRequest.newBuilder(URI.create(base + "/api/health")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, r1.statusCode());
            assertEquals(200, r2.statusCode());
            assertEquals(429, r3.statusCode());
        } finally {
            app.stop();
        }
    }

    @Test
    void busySemaphoreReturns429() throws Exception {
        DpiServer.ServerConfig cfg = new DpiServer.ServerConfig();
        cfg.maxConcurrent = 1;
        cfg.rateLimitRpm = 100;
        Javalin app = DpiServer.createApp(cfg);
        app.start(0);
        String base = "http://localhost:" + app.port();
        ExecutorService pool = Executors.newFixedThreadPool(6);
        try {
            List<Callable<Integer>> tasks = new ArrayList<>();
            for (int i = 0; i < 6; i++) {
                tasks.add(() -> {
                    var req = multipartRequest(base + "/api/analyze", "----bbusy", "sampleId",
                            null, "home".getBytes(StandardCharsets.UTF_8), null);
                    return CLIENT.send(req, HttpResponse.BodyHandlers.ofString()).statusCode();
                });
            }
            List<Future<Integer>> futures = pool.invokeAll(tasks);
            int got200 = 0, got429 = 0;
            for (var f : futures) {
                int code = f.get();
                if (code == 200) got200++;
                else if (code == 429) got429++;
            }
            assertTrue(got200 >= 1, "At least one request should succeed");
            assertTrue(got429 >= 1, "With maxConcurrent=1 and 6 concurrent requests, at least one should get 429");
        } finally {
            pool.shutdownNow();
            app.stop();
        }
    }

    @Test
    void downloadTtlExpiresAndReturns404() throws Exception {
        DpiServer.ServerConfig cfg = new DpiServer.ServerConfig();
        cfg.downloadTtlMs = 50; // 50 ms TTL for test
        Javalin app = DpiServer.createApp(cfg);
        app.start(0);
        String base = "http://localhost:" + app.port();
        try {
            var req = multipartRequest(base + "/api/analyze", "----bttl", "sampleId",
                    null, "school".getBytes(StandardCharsets.UTF_8), null);
            var res = CLIENT.send(req, HttpResponse.BodyHandlers.ofString());
            assertEquals(200, res.statusCode());
            String dlId = MAPPER.readTree(res.body()).get("downloadId").asText();

            Thread.sleep(80);
            var dl = CLIENT.send(HttpRequest.newBuilder(URI.create(base + "/api/download/" + dlId)).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(404, dl.statusCode());
        } finally {
            app.stop();
        }
    }
}
