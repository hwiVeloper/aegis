package kr.co.hectofinancial.common.detection.evidence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import org.junit.jupiter.api.Test;

class IdFormatTest {

    /** KST 2026-12-15 00:30. */
    static final Instant T = Instant.parse("2026-12-14T15:30:00Z");

    @Test
    void formatsPrefixDateAndPaddedNumber() {
        assertThat(IdFormat.of("p", "ABC", "yyyyMMdd", 10, "DTC_BL_SQ").format(123, T))
                .isEqualTo("ABC202612150000000123");
    }

    @Test
    void formatsNumberOnlyByDefault() {
        assertThat(IdFormat.of("p", "", "", 10, "DTC_BL_SQ").format(1, T)).isEqualTo("0000000001");
    }

    @Test
    void formatUsesKstDate() {
        assertThat(IdFormat.of("p", "", "yyyyMMdd", 3, "S").format(7, T)).isEqualTo("20261215007");
    }

    @Test
    void formatRejectsOverflow() {
        assertThatThrownBy(() -> IdFormat.of("p", "", "", 3, "S").format(1000, T))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("S").hasMessageContaining("3");
    }

    @Test
    void lengthAddsPrefixDateAndDigits() {
        assertThat(IdFormat.of("p", "AB", "yyMMdd", 10, "S").length()).isEqualTo(18);
    }

    @Test
    void rejectsBadValues() {
        assertThatThrownBy(() -> IdFormat.of("aegis.jdbc.id.prefix", "A B", "", 10, "S"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageStartingWith("aegis.jdbc.id.prefix");
        assertThatThrownBy(() -> IdFormat.of("x", "", "yyyy-MM", 10, "S"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> IdFormat.of("x", "", "", 0, "S")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> IdFormat.of("x", "", "", 19, "S")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> IdFormat.of("x", "A".repeat(20), "yyyyMMddHHmmss", 10, "S"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("40");
        assertThatThrownBy(() -> IdFormat.of("x", "", "", 10, "BAD-SEQ"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> IdFormat.of("x", "", "", 10, "S".repeat(31)))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
