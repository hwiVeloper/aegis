package kr.co.hectofinancial.common.detection.rule;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

class RequestPathMatcherTest {
    private final RequestPathMatcher m = new RequestPathMatcher();

    @Test void extractsIdVariable() {
        assertThat(m.extract(List.of("/api/accounts/{id}"), "/api/accounts/123", "id")).contains("123");
    }

    @Test void noMatch_empty() {
        assertThat(m.extract(List.of("/api/accounts/{id}"), "/api/other/123", "id")).isEmpty();
        assertThat(m.matches(List.of("/api/accounts/{id}"), "/api/other/123")).isFalse();
    }

    @Test void wildcard_matches() {
        assertThat(m.matches(List.of("/api/accounts/**"), "/api/accounts/1/tx")).isTrue();
    }

    @Test void emptyPatterns_noMatch() {
        assertThat(m.matches(List.of(), "/x")).isFalse();
        assertThat(m.matches(null, "/x")).isFalse();
    }
}
