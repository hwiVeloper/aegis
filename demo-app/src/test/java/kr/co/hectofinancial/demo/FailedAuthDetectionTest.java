package kr.co.hectofinancial.demo;

import static org.assertj.core.api.Assertions.assertThat;

import kr.co.hectofinancial.common.detection.support.RedisTestSupport;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;

@TestPropertySource(properties = {"detection.rules.R03.threshold=20", "detection.escalation.throttle-at=1"})
class FailedAuthDetectionTest extends AbstractE2E {

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        registerCommon(r);
        registerRedis(r, RedisTestSupport.portA(), RedisTestSupport.portA(), RedisTestSupport.portB());
    }

    @BeforeEach
    void reset() {
        RedisTestSupport.flushAll();
        resetDbAndRules();
        warmUp();
        RedisTestSupport.flushAll(); // the warm-up must not count towards the IP limit
    }

    @Test
    void failedAuthRequests_stillCountedByIp() {
        // R03 uses an epoch-aligned 60s window; start where the ~4s run cannot straddle a minute boundary
        long intoMinute = System.currentTimeMillis() % 60_000;
        if (intoMinute > 50_000) {
            sleep(60_000 - intoMinute + 50);
        }
        HttpHeaders h = appHeaders(unique("dev"));
        h.set(HttpHeaders.AUTHORIZATION, "Bearer invalid");
        for (int i = 1; i <= 25; i++) {
            ResponseEntity<String> r = get("/api/accounts", h);
            if (i <= 20) {
                assertThat(r.getStatusCode().value()).as("request %d", i).isEqualTo(401);
            } else {
                assertThat(r.getStatusCode().value()).as("request %d", i).isEqualTo(429);
                assertThat(code(r)).isEqualTo("RATE_LIMITED");
            }
            sleep(150); // ~6.6 req/s: stays under the R01 limit of 10/s
        }
        awaitEvents("IP", "R03", 1);
    }
}
