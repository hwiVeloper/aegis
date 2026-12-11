package kr.co.hectofinancial.common.detection.core;

/**
 * Makes client-controlled or otherwise untrusted text safe to put on one log line: control and invisible formatting
 * characters are removed and the result is capped in UTF-8 bytes. Use it for every such value that reaches a log.
 */
public final class SafeText {

    private SafeText() {
    }

    /**
     * {@code raw} without ISO control characters (CR, LF, TAB, NUL, ESC, NEL, ...), line/paragraph separators
     * (U+2028, U+2029) and format characters (bidi controls such as U+202E, zero-width characters, BOM), then
     * truncated to at most {@code maxBytes} UTF-8 bytes without splitting a code point. {@code null} stays
     * {@code null}.
     */
    public static String of(String raw, int maxBytes) {
        if (raw == null) {
            return null;
        }
        String clean = raw;
        if (raw.codePoints().anyMatch(SafeText::unsafe)) {
            StringBuilder sb = new StringBuilder(raw.length());
            raw.codePoints().filter(cp -> !unsafe(cp)).forEach(sb::appendCodePoint);
            clean = sb.toString();
        }
        return truncate(clean, maxBytes);
    }

    /** Truncates to at most {@code maxBytes} UTF-8 bytes without splitting a code point; removes nothing else. */
    public static String truncate(String s, int maxBytes) {
        if (s == null) {
            return null;
        }
        if (s.length() <= maxBytes / 3) {
            return s;
        }
        int bytes = 0;
        int end = 0;
        while (end < s.length()) {
            int cp = s.codePointAt(end);
            int len = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
            if (bytes + len > maxBytes) {
                break;
            }
            bytes += len;
            end += Character.charCount(cp);
        }
        return s.substring(0, end);
    }

    /** True for the code points {@link #of} removes: ISO control, line/paragraph separator and format characters. */
    public static boolean unsafe(int cp) {
        if (Character.isISOControl(cp)) {
            return true;
        }
        int type = Character.getType(cp);
        return type == Character.LINE_SEPARATOR || type == Character.PARAGRAPH_SEPARATOR || type == Character.FORMAT;
    }
}
