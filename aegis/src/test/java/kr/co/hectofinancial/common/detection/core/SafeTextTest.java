package kr.co.hectofinancial.common.detection.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class SafeTextTest {

    @Test
    void nullStaysNull() {
        assertThat(SafeText.of(null, 10)).isNull();
    }

    @Test
    void plainTextIsUnchanged() {
        assertThat(SafeText.of("Mozilla/5.0 (Linux; 한글)", 512)).isEqualTo("Mozilla/5.0 (Linux; 한글)");
    }

    @Test
    void removesIsoControls_crLfTabEscNulDel() {
        assertThat(SafeText.of("a\r\nb\tc\u001b[31md\u0000e\u007ff\u0085g", 512)).isEqualTo("abc[31mdefg");
    }

    @Test
    void removesLineAndParagraphSeparators() {
        assertThat(SafeText.of("a\u2028b\u2029c", 512)).isEqualTo("abc");
    }

    @Test
    void removesFormatCharacters_bidiAndZeroWidth() {
        assertThat(SafeText.of("a\u202Eb\u202Ac\u200Bd\u2066e\uFEFFf", 512)).isEqualTo("abcdef");
    }

    @Test
    void truncatesToMaxUtf8BytesWithoutSplittingACodePoint() {
        assertThat(SafeText.of("가나다", 7)).isEqualTo("가나");
        assertThat(SafeText.of("가나다", 9)).isEqualTo("가나다");
        String emoji = SafeText.of("😀".repeat(10), 10);
        assertThat(emoji).isEqualTo("😀😀");
        assertThat(SafeText.of("ab😀", 5)).isEqualTo("ab");
        String longUa = SafeText.of("x".repeat(2000), 512);
        assertThat(longUa.getBytes(StandardCharsets.UTF_8)).hasSize(512);
    }

    @Test
    void controlsAreRemovedBeforeTruncation() {
        assertThat(SafeText.of("\r\n\r\nabcd", 4)).isEqualTo("abcd");
    }

    @Test
    void truncate_keepsControlsButCapsBytes() {
        assertThat(SafeText.truncate("a\nbc", 3)).isEqualTo("a\nb");
        assertThat(SafeText.truncate(null, 3)).isNull();
    }
}
