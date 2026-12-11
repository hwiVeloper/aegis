package kr.co.hectofinancial.common.detection.identity;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SubjectHasherTest {
    @Test void sameInputSameHash() {
        var h = new SubjectHasher("k");
        assertThat(h.hash("ci")).isEqualTo(h.hash("ci")).hasSize(64).matches("[0-9a-f]{64}");
    }
    @Test void differentSecretDifferentHash() {
        assertThat(new SubjectHasher("a").hash("ci")).isNotEqualTo(new SubjectHasher("b").hash("ci"));
    }
    @Test void blankReturnsNull() {
        assertThat(new SubjectHasher("k").hash(" ")).isNull();
        assertThat(new SubjectHasher("k").hash(null)).isNull();
    }
}
