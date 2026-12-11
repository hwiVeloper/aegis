package kr.co.hectofinancial.demo;

import static org.awaitility.Awaitility.await;

import kr.co.hectofinancial.common.detection.rule.JdbcRuleProvider;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;

/** Shared plumbing of the end-to-end tests: real HTTP against the running demo app, H2 evidence, embedded Redis. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
abstract class AbstractE2E {

    static final String APP_UA = "DemoApp/1.0 okhttp/4.12";
    /** {@code detection.jdbc.table-prefix} of the demo's application.yml. */
    static final String TABLE_PREFIX = "TB_DTC_";
    private static final AtomicInteger SEQ = new AtomicInteger();
    private static final ObjectMapper JSON = new ObjectMapper();

    @LocalServerPort
    int port;
    @Autowired
    TestRestTemplate http;
    @Autowired
    JdbcTemplate jdbc;
    @Autowired
    JdbcRuleProvider rules;

    /** Datasource and test-speed settings shared by every E2E context. */
    static void registerCommon(DynamicPropertyRegistry r) {
        // renders schema-oracle.sql with TB_DTC_ and applies it to the shared in-memory H2 once
        DbTestSupport.dataSource("", TABLE_PREFIX);
        r.add("spring.datasource.url",
                () -> "jdbc:h2:mem:detection;MODE=Oracle;DB_CLOSE_DELAY=-1;DATABASE_TO_UPPER=TRUE");
        r.add("spring.datasource.username", () -> "sa");
        r.add("spring.datasource.password", () -> "");
        r.add("spring.datasource.driver-class-name", () -> "org.h2.Driver");
        // the default profile has no fallback secrets (M14)
        r.add("detection.hmac-secret", () -> "e2e-test-hmac-secret");
        r.add("detection.admin.api-key", () -> "demo-admin-key");
        r.add("detection.evidence.flush-interval-ms", () -> "100");
        // 50ms is the production default; a cold test JVM would turn JIT pauses into fail-open noise.
        r.add("detection.redis.node-timeout-ms", () -> "500");
    }

    /**
     * The VIP factory ({@code redisConnectionFactory}) uses database 1 of its node, so its keyspace stays separate even
     * when it shares the node with a write factory (a write through it would be visible).
     */
    static void registerRedis(DynamicPropertyRegistry r, int read, int write1, int write2) {
        r.add("demo.redis.read.host", () -> "127.0.0.1");
        r.add("demo.redis.read.port", () -> read);
        r.add("demo.redis.read.database", () -> 1);
        r.add("demo.redis.write1.host", () -> "127.0.0.1");
        r.add("demo.redis.write1.port", () -> write1);
        r.add("demo.redis.write2.host", () -> "127.0.0.1");
        r.add("demo.redis.write2.port", () -> write2);
    }

    /** Clean DB tables, then re-seed the rules from the demo's application.yml. */
    void resetDbAndRules() {
        DbTestSupport.truncateAll("", TABLE_PREFIX);
        rules.seedIfMissing();
        rules.refresh();
    }

    static String unique(String prefix) {
        return prefix + "-" + Long.toString(System.nanoTime(), 36) + "-" + SEQ.incrementAndGet();
    }

    HttpHeaders appHeaders(String deviceId) {
        HttpHeaders h = new HttpHeaders();
        h.set("X-App-Version", "1.0.0");
        h.set("X-Device-Os", "ANDROID");
        h.set("X-Os-Version", "14");
        h.set("X-Device-Id", deviceId);
        h.set(HttpHeaders.USER_AGENT, APP_UA);
        return h;
    }

    HttpHeaders appHeaders(String deviceId, String ci) {
        HttpHeaders h = appHeaders(deviceId);
        h.set("X-Test-Encrypted-Ci", ci);
        return h;
    }

    ResponseEntity<String> get(String path, HttpHeaders headers) {
        return http.exchange("http://localhost:" + port + path, HttpMethod.GET, new HttpEntity<>(headers),
                String.class);
    }

    ResponseEntity<String> post(String path, HttpHeaders headers, String jsonBody) {
        HttpHeaders h = new HttpHeaders();
        h.putAll(headers);
        h.setContentType(MediaType.APPLICATION_JSON);
        return http.exchange("http://localhost:" + port + path, HttpMethod.POST, new HttpEntity<>(jsonBody, h),
                String.class);
    }

    HttpHeaders adminHeaders(String ci) {
        HttpHeaders h = new HttpHeaders();
        h.set("X-Admin-Api-Key", "demo-admin-key");
        h.set("X-Operator-Id", "tester");
        if (ci != null) {
            h.set("X-Encrypted-Ci", ci);
        }
        return h;
    }

    /** Response code of a detection rejection ("RATE_LIMITED" ...), or null for a normal response. */
    static String code(ResponseEntity<String> r) {
        try {
            JsonNode n = JSON.readTree(r.getBody());
            return n != null && n.has("code") ? n.get("code").asText() : null;
        } catch (Exception e) {
            return null;
        }
    }

    static JsonNode json(ResponseEntity<String> r) {
        try {
            return JSON.readTree(r.getBody());
        } catch (Exception e) {
            throw new IllegalStateException("not JSON: " + r.getBody(), e);
        }
    }

    /** Sleeps until the next second boundary + 50ms so a 1-second window is not split by the burst. */
    static void alignToNextSecond() {
        long now = System.currentTimeMillis();
        long target = (now / 1000 + 1) * 1000 + 50;
        sleep(target - now);
    }

    static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    /** One aligned window: n sequential GET /api/accounts requests, all with the given headers. */
    List<ResponseEntity<String>> burst(int n, HttpHeaders headers) {
        alignToNextSecond();
        long start = System.currentTimeMillis();
        List<ResponseEntity<String>> out = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            out.add(get("/api/accounts", headers));
        }
        long took = System.currentTimeMillis() - start;
        if (took > 900) {
            throw new IllegalStateException("burst of " + n + " took " + took + "ms; the 1s window would be split");
        }
        return out;
    }

    /** Warms up the HTTP stack, JIT, Lua script cache and Redis connections before timing-sensitive bursts. */
    void warmUp() {
        String device = unique("warm");
        for (int i = 0; i < 3; i++) {
            get("/api/accounts", appHeaders(device, unique("warm-ci")));
        }
    }

    int countEvents(String dimension, String ruleId) {
        Integer c = jdbc.queryForObject("SELECT COUNT(*) FROM TB_DTC_EVENT WHERE DIMENSION=? AND RULE_ID=?",
                Integer.class, dimension, ruleId);
        return c == null ? 0 : c;
    }

    void awaitEvents(String dimension, String ruleId, int expected) {
        await().atMost(Duration.ofSeconds(15)).pollInterval(Duration.ofMillis(100))
                .untilAsserted(() -> org.assertj.core.api.Assertions.assertThat(countEvents(dimension, ruleId))
                        .as("events %s/%s", dimension, ruleId).isEqualTo(expected));
    }
}
