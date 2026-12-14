package kr.co.hectofinancial.common.detection.evidence;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.regex.Pattern;

/**
 * Shape of one table's key: {@code prefix + date + zero-padded sequence number}, e.g. {@code ABC20261214} +
 * {@code 0000000123}. Every part has a fixed width, so the key length is known at startup and keys of one table sort
 * in the order they were made. The date is the KST date of the application clock.
 *
 * @param prefix fixed text, {@code [A-Za-z0-9_-]}, at most 20 characters; empty for none
 * @param dateFormat a sequence of {@code yyyy yy MM dd HH mm ss}; empty for no date
 * @param digits width of the sequence number, 1 to 18 (the value is read as a {@code long})
 * @param sequence sequence name, optionally schema-qualified; validated, so safe to put into SQL
 */
public record IdFormat(String prefix, String dateFormat, int digits, String sequence) {

    public static final int MAX_ID_LENGTH = 40;
    static final ZoneId ZONE = ZoneId.of("Asia/Seoul");
    private static final Pattern PREFIX = Pattern.compile("[A-Za-z0-9_-]{0,20}");
    private static final Pattern DATE = Pattern.compile("(yyyy|yy|MM|dd|HH|mm|ss)*");
    private static final Pattern SEQUENCE =
            Pattern.compile("([A-Za-z][A-Za-z0-9_$#]{0,29}\\.)?[A-Za-z][A-Za-z0-9_$#]{0,29}");
    private static final int MAX_DIGITS = 18;

    public IdFormat {
        prefix = prefix == null ? "" : prefix;
        dateFormat = dateFormat == null ? "" : dateFormat;
        validate("id format", prefix, dateFormat, digits, sequence);
    }

    /**
     * Validates the parts.
     *
     * @param property base of the property named in every error message, e.g. {@code aegis.jdbc.id.tables.block}
     *        gives {@code aegis.jdbc.id.tables.block.prefix}
     * @throws IllegalArgumentException when a part is invalid or the key would exceed {@value #MAX_ID_LENGTH}
     */
    public static IdFormat of(String property, String prefix, String dateFormat, int digits, String sequence) {
        String p = prefix == null ? "" : prefix;
        String d = dateFormat == null ? "" : dateFormat;
        validate(property, p, d, digits, sequence);
        return new IdFormat(p, d, digits, sequence);
    }

    private static void validate(String property, String p, String d, int digits, String sequence) {
        if (!PREFIX.matcher(p).matches()) {
            throw new IllegalArgumentException(property + ".prefix '" + p
                    + "' must match [A-Za-z0-9_-] and be at most 20 characters");
        }
        if (!DATE.matcher(d).matches()) {
            throw new IllegalArgumentException(property + ".date-format '" + d
                    + "' may only combine yyyy, yy, MM, dd, HH, mm and ss");
        }
        if (digits < 1 || digits > MAX_DIGITS) {
            throw new IllegalArgumentException(property + ".digits must be 1 to " + MAX_DIGITS + " but was " + digits);
        }
        if (sequence == null || !SEQUENCE.matcher(sequence).matches()) {
            throw new IllegalArgumentException(property + ".sequence '" + sequence
                    + "' must be an identifier [A-Za-z][A-Za-z0-9_$#]* of at most 30 characters");
        }
        int length = p.length() + d.length() + digits;
        if (length > MAX_ID_LENGTH) {
            throw new IllegalArgumentException(property + ": prefix + date-format + digits is " + length
                    + " characters; the key column holds " + MAX_ID_LENGTH);
        }
    }

    /** Length of every key of this format. */
    public int length() {
        return prefix.length() + dateFormat.length() + digits;
    }

    /**
     * @param number the sequence value
     * @param now the time whose KST date goes into the key
     * @throws IdGenerationException when the number has more than {@code digits} digits (cutting it would reuse keys)
     */
    public String format(long number, Instant now) {
        String n = Long.toString(number);
        if (number < 0 || n.length() > digits) {
            throw new IdGenerationException("sequence " + sequence + " returned " + number + ", which does not fit "
                    + digits + " digits: raise aegis.jdbc.id digits or reset the sequence");
        }
        String date = dateFormat.isEmpty() ? "" : DateTimeFormatter.ofPattern(dateFormat).withZone(ZONE).format(now);
        return prefix + date + "0".repeat(digits - n.length()) + n;
    }
}
