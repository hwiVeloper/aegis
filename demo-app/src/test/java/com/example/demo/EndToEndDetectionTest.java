package com.example.demo;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import com.example.detection.support.DbTestSupport;
import com.example.detection.support.RedisTestSupport;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

class EndToEndDetectionTest extends AbstractE2E {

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
     * Brief expectation (USER escalation WARN -> RATE_LIMITED -> TEMPORARILY_BLOCKED) holds when the burst comes from
     * one customer on a new device each window. With one fixed device the DEVICE dimension (cap THROTTLE) escalates
     * and rejects in the pre-auth filter first, so the USER dimension never sees the over-limit request (see
     * {@link #burst_sameDevice_deviceThrottledAndUserNotEscalated}).
     */
    @Test
    void burst_escalatesAcrossWindows() {
        String ci = unique("ci");
        String[] expected = {null, "RATE_LIMITED", "RATE_LIMITED", "TEMPORARILY_BLOCKED"};
        for (int w = 0; w < 4; w++) {
            List<ResponseEntity<String>> rs = burst(11, appHeaders(unique("dev"), ci));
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
        // the block is active: even a normal-speed request from a fresh device is rejected
        alignToNextSecond();
        ResponseEntity<String> after = get("/api/accounts", appHeaders(unique("dev"), ci));
        assertThat(after.getStatusCode().value()).isEqualTo(429);
        assertThat(code(after)).isEqualTo("TEMPORARILY_BLOCKED");

        awaitEvents("USER", "R01", 4);
        awaitEvents("DEVICE", "R01", 4); // one per window: each window used its own device
        Integer blocks = jdbc.queryForObject(
                "SELECT COUNT(*) FROM DTC_BLOCK WHERE DIMENSION='USER' AND BLOCK_TYPE='TEMP_BLOCK'", Integer.class);
        assertThat(blocks).isEqualTo(1);
    }

    @Test
    void burst_sameDevice_deviceThrottledAndUserNotEscalated() {
        String device = unique("dev");
        String ci = unique("ci");
        HttpHeaders h = appHeaders(device, ci);
        for (int w = 1; w <= 4; w++) {
            List<ResponseEntity<String>> rs = burst(11, h);
            ResponseEntity<String> eleventh = rs.get(10);
            if (w == 1) {
                assertThat(eleventh.getStatusCode().value()).isEqualTo(200);
            } else {
                // DEVICE is capped at THROTTLE: RATE_LIMITED in every later window, never TEMPORARILY_BLOCKED
                assertThat(eleventh.getStatusCode().value()).as("window %d", w).isEqualTo(429);
                assertThat(code(eleventh)).as("window %d", w).isEqualTo("RATE_LIMITED");
            }
        }
        // no active block: a normal-rate request is clean and allowed
        alignToNextSecond();
        assertThat(get("/api/accounts", h).getStatusCode().value()).isEqualTo(200);
        awaitEvents("DEVICE", "R01", 4);
        Integer blocks = jdbc.queryForObject("SELECT COUNT(*) FROM DTC_BLOCK", Integer.class);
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
                    "SELECT COUNT(*) FROM DTC_EVENT WHERE RULE_ID='R07' AND ACTION='REJECT'", Integer.class);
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
        Integer active = jdbc.queryForObject("SELECT COUNT(*) FROM DTC_BLOCK WHERE RELEASED_AT IS NULL",
                Integer.class);
        assertThat(active).isZero();
    }
}
