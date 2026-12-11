package kr.co.hectofinancial.demo;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import kr.co.hectofinancial.common.detection.support.RedisTestSupport;
import com.fasterxml.jackson.databind.JsonNode;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

class EndToEndDetectionTest extends AbstractE2E {

    @Autowired
    ApplicationContext context;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        registerCommon(r);
        // read = node A (the "VIP"), write1 = node A, write2 = node B
        registerRedis(r, RedisTestSupport.portA(), RedisTestSupport.portA(), RedisTestSupport.portB());
    }

    @BeforeEach
    void reset() {
        RedisTestSupport.flushAll();
        resetDbAndRules();
        warmUp();
    }

    @Test
    void normalUser_underLimit_allOk() {
        HttpHeaders h = appHeaders(unique("dev"), unique("ci"));
        for (ResponseEntity<String> r : burst(5, h)) {
            assertThat(r.getStatusCode().value()).isEqualTo(200);
        }
    }

    /**
     * The brief's scenario with ONE device (R35): the DEVICE throttle is parked in the pre-auth filter, the request
     * continues to the post-auth phase, the USER is counted too and escalates to TEMP_BLOCK by the 4th window.
     */
    @Test
    void burst_escalatesAcrossWindows() {
        String ci = unique("ci");
        HttpHeaders h = appHeaders(unique("dev"), ci);
        String[] expected = {null, "RATE_LIMITED", "RATE_LIMITED", "TEMPORARILY_BLOCKED"};
        for (int w = 0; w < 4; w++) {
            List<ResponseEntity<String>> rs = burst(11, h);
            for (int i = 0; i < 10; i++) {
                assertThat(rs.get(i).getStatusCode().value()).as("window %d request %d", w + 1, i + 1).isEqualTo(200);
            }
            ResponseEntity<String> eleventh = rs.get(10);
            if (expected[w] == null) {
                assertThat(eleventh.getStatusCode().value()).as("window 1 11th").isEqualTo(200); // WARN only
            } else {
                assertThat(eleventh.getStatusCode().value()).as("window %d 11th", w + 1).isEqualTo(429);
                assertThat(code(eleventh)).as("window %d code", w + 1).isEqualTo(expected[w]);
            }
        }
        // the USER block is active: even a normal-speed request is rejected
        alignToNextSecond();
        ResponseEntity<String> after = get("/api/accounts", h);
        assertThat(after.getStatusCode().value()).isEqualTo(429);
        assertThat(code(after)).isEqualTo("TEMPORARILY_BLOCKED");

        awaitEvents("USER", "R01", 4);
        awaitEvents("DEVICE", "R01", 4);
        Integer blocks = jdbc.queryForObject(
                "SELECT COUNT(*) FROM TB_DTC_BLOCK WHERE DIMENSION='USER' AND BLOCK_TYPE='TEMP_BLOCK'", Integer.class);
        assertThat(blocks).isEqualTo(1);
    }

    /** One customer rotating devices: every window starts a fresh DEVICE, USER escalates the same way. */
    @Test
    void burst_rotatingDevices_userEscalatesToTempBlock() {
        String ci = unique("ci");
        String[] expected = {null, "RATE_LIMITED", "RATE_LIMITED", "TEMPORARILY_BLOCKED"};
        for (int w = 0; w < 4; w++) {
            List<ResponseEntity<String>> rs = burst(11, appHeaders(unique("dev"), ci));
            ResponseEntity<String> eleventh = rs.get(10);
            if (expected[w] == null) {
                assertThat(eleventh.getStatusCode().value()).isEqualTo(200);
            } else {
                assertThat(eleventh.getStatusCode().value()).isEqualTo(429);
                assertThat(code(eleventh)).isEqualTo(expected[w]);
            }
        }
        alignToNextSecond();
        ResponseEntity<String> after = get("/api/accounts", appHeaders(unique("dev"), ci));
        assertThat(code(after)).isEqualTo("TEMPORARILY_BLOCKED");
        awaitEvents("USER", "R01", 4);
        awaitEvents("DEVICE", "R01", 4);
    }

    /** Anonymous (no CI) same-device burst: only the DEVICE dimension exists, so it stays at THROTTLE. */
    @Test
    void burst_deviceOnly_staysThrottled() {
        HttpHeaders h = appHeaders(unique("dev"));
        for (int w = 1; w <= 4; w++) {
            ResponseEntity<String> eleventh = burst(11, h).get(10);
            if (w == 1) {
                assertThat(eleventh.getStatusCode().value()).isEqualTo(200);
            } else {
                assertThat(eleventh.getStatusCode().value()).as("window %d", w).isEqualTo(429);
                assertThat(code(eleventh)).as("window %d", w).isEqualTo("RATE_LIMITED");
            }
        }
        alignToNextSecond();
        assertThat(get("/api/accounts", h).getStatusCode().value()).isEqualTo(200);
        awaitEvents("DEVICE", "R01", 4);
        Integer blocks = jdbc.queryForObject("SELECT COUNT(*) FROM TB_DTC_BLOCK", Integer.class);
        assertThat(blocks).isZero();
    }

    @Test
    void curlWithoutHeaders_anonymous_rejected403() {
        HttpHeaders h = new HttpHeaders();
        h.set(HttpHeaders.USER_AGENT, "curl/8.5.0");
        ResponseEntity<String> r = get("/api/accounts", h);
        assertThat(r.getStatusCode().value()).isEqualTo(403);
        assertThat(code(r)).isEqualTo("BLOCKED");
        await().atMost(Duration.ofSeconds(15)).untilAsserted(() -> {
            Integer rejects = jdbc.queryForObject(
                    "SELECT COUNT(*) FROM TB_DTC_EVENT WHERE RULE_ID='R07' AND ACTION='REJECT'", Integer.class);
            assertThat(rejects).isGreaterThanOrEqualTo(1);
        });
    }

    @Test
    void webviewExemptPath_missingHeadersAllowed() {
        HttpHeaders h = new HttpHeaders();
        h.set(HttpHeaders.USER_AGENT, "Mozilla/5.0 (Linux; Android 14; wv)");
        ResponseEntity<String> r = get("/web/home", h);
        assertThat(r.getStatusCode().value()).isEqualTo(200);
    }

    @Test
    void manualReleaseViaAdminApi_unblocks() {
        String ci = unique("ci");
        for (int w = 0; w < 4; w++) {
            burst(11, appHeaders(unique("dev"), ci));
        }
        alignToNextSecond();
        ResponseEntity<String> blocked = get("/api/accounts", appHeaders(unique("dev"), ci));
        assertThat(code(blocked)).isEqualTo("TEMPORARILY_BLOCKED");

        await().atMost(Duration.ofSeconds(15)).untilAsserted(() -> {
            ResponseEntity<String> list = get("/internal/detection/blocks?activeOnly=true", adminHeaders(ci));
            assertThat(list.getStatusCode().value()).isEqualTo(200);
            assertThat(json(list).get("items")).hasSize(1);
        });
        ResponseEntity<String> list = get("/internal/detection/blocks?activeOnly=true", adminHeaders(ci));
        long id = json(list).get("items").get(0).get("blockId").asLong();

        HttpHeaders admin = adminHeaders(null);
        ResponseEntity<String> rel = post("/internal/detection/blocks/" + id + "/release", admin,
                "{\"reason\":\"false positive\"}");
        assertThat(rel.getStatusCode().value()).isEqualTo(200);

        ResponseEntity<String> after = get("/api/accounts", appHeaders(unique("dev"), ci));
        assertThat(after.getStatusCode().value()).isEqualTo(200);
        Integer active = jdbc.queryForObject("SELECT COUNT(*) FROM TB_DTC_BLOCK WHERE RELEASED_AT IS NULL",
                Integer.class);
        assertThat(active).isZero();
    }

    /**
     * The common-module pattern: the library writes only through the factories named in
     * {@code detection.redis.write-connection-factories}, never through the VIP factory {@code redisConnectionFactory}.
     * In this test the VIP shares node A with {@code redisConnectionFactory1} but uses database 1, so any write through
     * it would show up in its own keyspace.
     */
    @Test
    void vipFactoryUntouched() {
        String ci = unique("ci");
        for (int w = 0; w < 2; w++) {
            burst(11, appHeaders(unique("dev"), ci)); // counters, violation counters, first-violation markers
        }
        RedisConnectionFactory vip = context.getBean("redisConnectionFactory", RedisConnectionFactory.class);
        RedisConnectionFactory write1 = context.getBean("redisConnectionFactory1", RedisConnectionFactory.class);
        RedisConnectionFactory write2 = context.getBean("redisConnectionFactory2", RedisConnectionFactory.class);
        assertThat(detectionKeys(write1)).as("det: keys on write node 1").isNotEmpty();
        assertThat(detectionKeys(write2)).as("det: keys on write node 2").isNotEmpty();
        assertThat(detectionKeys(vip)).as("det: keys in the VIP keyspace").isEmpty();
        // let the asynchronous evidence of this test land before the next test truncates the tables
        awaitEvents("USER", "R01", 2);
        awaitEvents("DEVICE", "R01", 2);
    }

    /** {@code detection.identity.evidence-headers} values are stored and returned as {@code clientHeaders}. */
    @Test
    void eventsUseClientHeaders() {
        burst(11, appHeaders(unique("dev"))); // anonymous: one DEVICE R01 event
        awaitEvents("DEVICE", "R01", 1);
        ResponseEntity<String> r = get("/internal/detection/events?ruleId=R01&dimension=DEVICE", adminHeaders(null));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        JsonNode headers = json(r).get("items").get(0).get("clientHeaders");
        assertThat(headers.get("X-App-Version").asText()).isEqualTo("1.0.0");
        assertThat(headers.get("X-Device-Os").asText()).isEqualTo("ANDROID");
        assertThat(headers.get("X-Os-Version").asText()).isEqualTo("14");
        assertThat(headers.has("X-Device-Id")).as("the device id is stored as a hash only").isFalse();
    }

    /** {@code detection.jdbc.table-prefix: TB_DTC_}: evidence and rules live in TB_DTC_*, no DTC_* table exists. */
    @Test
    void tablesArePrefixed() {
        burst(11, appHeaders(unique("dev"))); // one DEVICE R01 event
        await().atMost(Duration.ofSeconds(15)).untilAsserted(() -> assertThat(jdbc.queryForObject(
                "SELECT COUNT(*) FROM TB_DTC_EVENT WHERE DIMENSION='DEVICE' AND RULE_ID='R01'", Integer.class))
                .isEqualTo(1));
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM TB_DTC_RULE", Integer.class)).isEqualTo(7);
        Integer unprefixed = jdbc.queryForObject(
                "SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME LIKE 'DTC\\_%' ESCAPE '\\'",
                Integer.class);
        assertThat(unprefixed).as("tables with the library default prefix DTC_").isZero();
    }

    private static Set<byte[]> detectionKeys(RedisConnectionFactory f) {
        try (RedisConnection c = f.getConnection()) {
            return c.keyCommands().keys("det:*".getBytes(StandardCharsets.UTF_8));
        }
    }
}
