package kr.co.hectofinancial.common.detection.evidence;

/**
 * Hands out the key of a new BLOCK, RULE_HIST or ADMIN_AUDIT row. The default is {@link SequenceIdGenerator}
 * ({@code aegis.jdbc.id}); an application with its own numbering scheme registers a bean of this type instead. The
 * value must be unique per table and at most {@value IdFormat#MAX_ID_LENGTH} characters.
 */
@FunctionalInterface
public interface DetectionIdGenerator {

    String next(IdTable table);
}
