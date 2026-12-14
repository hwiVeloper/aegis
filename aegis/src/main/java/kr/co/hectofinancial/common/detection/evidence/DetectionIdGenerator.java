package kr.co.hectofinancial.common.detection.evidence;

import java.util.regex.Pattern;

/**
 * Hands out the key of a new BLOCK, RULE_HIST or ADMIN_AUDIT row. The default is {@link SequenceIdGenerator}
 * ({@code aegis.jdbc.id}); an application with its own numbering scheme registers a bean of this type instead. The
 * value must be unique per table and match {@code [A-Za-z0-9_-]{1,40}} (the admin API addresses blocks by it); an
 * application bean is wrapped by {@link #checked}, so a value outside that, or anything it throws, fails the insert
 * with an {@link IdGenerationException}.
 */
@FunctionalInterface
public interface DetectionIdGenerator {

    /** What every key must match: the release path of the admin API accepts nothing else. */
    Pattern KEY = Pattern.compile("[A-Za-z0-9_-]{1," + IdFormat.MAX_ID_LENGTH + "}");

    String next(IdTable table);

    /**
     * Wraps an application's generator: keys outside {@link #KEY} and anything it throws become an
     * {@link IdGenerationException} naming the table (an internal error in the admin API, never echoed).
     */
    static DetectionIdGenerator checked(DetectionIdGenerator app) {
        return table -> {
            String id;
            try {
                id = app.next(table);
            } catch (RuntimeException e) {
                throw new IdGenerationException("application DetectionIdGenerator failed for " + table.propertyName(),
                        e);
            }
            if (id == null || !KEY.matcher(id).matches()) {
                throw new IdGenerationException("application DetectionIdGenerator returned "
                        + (id == null ? "null" : "a key of " + id.length() + " characters outside " + KEY.pattern())
                        + " for " + table.propertyName());
            }
            return id;
        };
    }
}
