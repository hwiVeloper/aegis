package kr.co.hectofinancial.common.detection.identity;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class ClientHeadersTest {

    private static int bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8).length;
    }

    @Test
    void sanitize_removesControlCharacters() {
        assertThat(ClientHeaders.sanitize("5.2.1\r\nX: y")).isEqualTo("5.2.1X: y");
        assertThat(ClientHeaders.sanitize("a\tb\u0000c\u007fd")).isEqualTo("abcd");
    }

    @Test
    void sanitize_capsAtSixtyFourBytesWithoutSplittingACharacter() {
        String out = ClientHeaders.sanitize("한".repeat(200));
        assertThat(bytes(out)).isLessThanOrEqualTo(64);
        assertThat(out).isEqualTo("한".repeat(21));
        assertThat(out).doesNotContain("\uFFFD");
        String emoji = ClientHeaders.sanitize("😀".repeat(40));
        assertThat(bytes(emoji)).isLessThanOrEqualTo(64);
        assertThat(emoji).isEqualTo("😀".repeat(16));
    }

    @Test
    void sanitize_nullStaysNull() {
        assertThat(ClientHeaders.sanitize(null)).isNull();
    }

    @Test
    void toJson_emptyOrNullMapIsNull() {
        assertThat(ClientHeaders.toJson(Map.of())).isNull();
        assertThat(ClientHeaders.toJson(null)).isNull();
    }

    @Test
    void toJson_keepsOrderAndRoundTrips() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("X-Os-Version", "14");
        m.put("X-App-Version", "5.2.1");
        m.put("A-Header", "한글");
        String json = ClientHeaders.toJson(m);
        assertThat(json).isEqualTo("{\"X-Os-Version\":\"14\",\"X-App-Version\":\"5.2.1\",\"A-Header\":\"한글\"}");
        assertThat(List.copyOf(ClientHeaders.fromJson(json).keySet()))
                .containsExactly("X-Os-Version", "X-App-Version", "A-Header");
        assertThat(ClientHeaders.fromJson(json)).isEqualTo(m);
    }

    @Test
    void toJson_overflowDropsTrailingEntriesAndMarksTruncated() {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 0; i < 30; i++) {
            m.put(String.format("H%02d", i), "v".repeat(64));
        }
        String json = ClientHeaders.toJson(m);
        assertThat(bytes(json)).isLessThanOrEqualTo(1000);
        assertThat(json).contains("\"_truncated\":\"true\"");
        Map<String, String> back = ClientHeaders.fromJson(json);
        List<String> keys = List.copyOf(back.keySet());
        assertThat(keys.get(0)).isEqualTo("H00");
        assertThat(keys.get(keys.size() - 1)).isEqualTo("_truncated");
        assertThat(keys).hasSizeLessThan(31).contains("H01", "H02");
        for (int i = 0; i < keys.size() - 1; i++) {
            assertThat(keys.get(i)).isEqualTo(String.format("H%02d", i));
        }
    }

    @Test
    void toJson_multiByteValuesStillFitInBytes() {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 0; i < 30; i++) {
            m.put("H" + i, "가".repeat(100));
        }
        assertThat(bytes(ClientHeaders.toJson(m))).isLessThanOrEqualTo(1000);
    }

    @Test
    void toJson_sanitizesValuesEvenWhenCallerDidNot() {
        assertThat(ClientHeaders.toJson(Map.of("X-A", "a\r\nb"))).isEqualTo("{\"X-A\":\"ab\"}");
    }

    @Test
    void sanitize_removesLineSeparatorsAndBidiControls() {
        assertThat(ClientHeaders.sanitize("1\u2028FORGED\u2029x\u202Ey\u200Bz")).isEqualTo("1FORGEDxyz");
    }

    @Test
    void toJson_stripsUnsafeCharactersFromNamesToo() {
        assertThat(ClientHeaders.toJson(Map.of("X-A\u2028\u202E", "v"))).isEqualTo("{\"X-A\":\"v\"}");
    }

    @Test
    void toJson_nameThatBecomesTheTruncatedMarkerAfterStripping_cannotCarryAValue() {
        java.util.Map<String, String> m = new java.util.LinkedHashMap<>();
        m.put("A", "1");
        m.put("_trunc\u200Bated", "evil");
        String json = ClientHeaders.toJson(m);
        assertThat(json).doesNotContain("evil").contains("\"_truncated\":\"true\"").contains("\"A\":\"1\"");
    }

    @Test
    void fromJson_nullBlankOrBrokenIsNull() {
        assertThat(ClientHeaders.fromJson(null)).isNull();
        assertThat(ClientHeaders.fromJson(" ")).isNull();
        assertThat(ClientHeaders.fromJson("{not json")).isNull();
    }

    @Test
    void truncateUtf8_cutsOnCharacterBoundary() {
        assertThat(ClientHeaders.truncateUtf8("abc", 64)).isEqualTo("abc");
        assertThat(ClientHeaders.truncateUtf8("가나다", 7)).isEqualTo("가나");
    }
}
