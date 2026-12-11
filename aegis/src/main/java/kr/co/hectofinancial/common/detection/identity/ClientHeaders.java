package kr.co.hectofinancial.common.detection.identity;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Sanitising and JSON (de)serialisation of the {@code evidence-headers} values kept with every evidence event
 * (EVENT.CLIENT_HEADERS). Values lose control characters (so a header can never forge log lines or JSON structure) and
 * are capped at {@value #MAX_VALUE_BYTES} UTF-8 bytes; the whole JSON never exceeds {@value #MAX_JSON_BYTES} bytes.
 * Uses a library-private {@link ObjectMapper}, never the host's (R22).
 */
public final class ClientHeaders {

    public static final int MAX_VALUE_BYTES = 64;
    public static final int MAX_JSON_BYTES = 1000;
    /** Marker entry added when trailing headers had to be dropped to fit {@value #MAX_JSON_BYTES} bytes. */
    public static final String TRUNCATED_KEY = "_truncated";

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final TypeReference<LinkedHashMap<String, String>> MAP_TYPE = new TypeReference<>() { };

    private ClientHeaders() {
    }

    /** Removes ISO control characters (CR, LF, TAB, NUL, ...) and caps the value at 64 UTF-8 bytes. */
    public static String sanitize(String raw) {
        if (raw == null) {
            return null;
        }
        StringBuilder sb = new StringBuilder(raw.length());
        raw.codePoints().filter(cp -> !Character.isISOControl(cp)).forEach(sb::appendCodePoint);
        return truncateUtf8(sb.toString(), MAX_VALUE_BYTES);
    }

    /** Truncates to at most {@code maxBytes} UTF-8 bytes without splitting a code point. */
    public static String truncateUtf8(String s, int maxBytes) {
        if (s == null) {
            return null;
        }
        if (s.length() <= maxBytes / 3 || s.getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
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

    /**
     * {@code {"Name":"value",...}} in map order, at most 1000 UTF-8 bytes; {@code null} for a null or empty map. When it
     * does not fit, entries are dropped from the end and {@code "_truncated":"true"} is appended.
     */
    public static String toJson(Map<String, String> headers) {
        if (headers == null || headers.isEmpty()) {
            return null;
        }
        List<Map.Entry<String, String>> entries = new ArrayList<>();
        boolean marked = false;
        for (Map.Entry<String, String> e : headers.entrySet()) {
            if (e.getKey() == null || e.getValue() == null) {
                continue;
            }
            if (TRUNCATED_KEY.equals(e.getKey())) {
                marked = true;
            } else {
                entries.add(Map.entry(e.getKey(), sanitize(e.getValue())));
            }
        }
        if (entries.isEmpty() && !marked) {
            return null;
        }
        for (int keep = entries.size(); keep >= 0; keep--) {
            boolean mark = marked || keep < entries.size();
            String json = write(entries, keep, mark);
            if (json.getBytes(StandardCharsets.UTF_8).length <= MAX_JSON_BYTES) {
                return json;
            }
        }
        return "{\"" + TRUNCATED_KEY + "\":\"true\"}";
    }

    private static String write(List<Map.Entry<String, String>> entries, int keep, boolean mark) {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 0; i < keep; i++) {
            m.put(entries.get(i).getKey(), entries.get(i).getValue());
        }
        if (mark) {
            m.put(TRUNCATED_KEY, "true");
        }
        try {
            return MAPPER.writeValueAsString(m);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Inverse of {@link #toJson}, order preserved; {@code null} for null, blank or unreadable input. */
    public static Map<String, String> fromJson(String json) {
        if (json == null || json.isBlank()) {
            return null;
        }
        try {
            return MAPPER.readValue(json, MAP_TYPE);
        } catch (JsonProcessingException | RuntimeException e) {
            return null;
        }
    }
}
