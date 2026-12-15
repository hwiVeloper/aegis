package kr.co.hectofinancial.common.detection.evidence;

import java.util.regex.Pattern;

/**
 * Names of the five library tables, optionally schema-qualified ({@code OWNER.<prefix>EVENT}). Every SQL statement of
 * the library takes its table names from here; the names are validated identifiers, so they can be concatenated into
 * SQL safely.
 *
 * <p>Rules (Oracle 12.1 compatible): schema and prefix match {@code [A-Za-z][A-Za-z0-9_$#]*}; the longest table name
 * ({@code <prefix>ADMIN_AUDIT}) is at most 30 bytes, so the prefix is at most {@value #MAX_PREFIX_LENGTH} characters;
 * the schema is at most 30 bytes.
 */
public record DetectionTables(String event, String block, String rule, String ruleHist, String adminAudit) {

    public static final String PREFIX_PROPERTY = "aegis.jdbc.table-prefix";
    public static final String SCHEMA_PROPERTY = "aegis.jdbc.schema";
    /** Oracle 12.1 identifier limit in bytes (the validated characters are ASCII, so bytes = characters). */
    static final int MAX_IDENTIFIER_BYTES = 30;
    private static final String LONGEST_SUFFIX = "ADMIN_AUDIT";
    public static final int MAX_PREFIX_LENGTH = MAX_IDENTIFIER_BYTES - LONGEST_SUFFIX.length();
    private static final Pattern IDENTIFIER = Pattern.compile("[A-Za-z][A-Za-z0-9_$#]*");
    private static final Pattern TABLE_NAME = Pattern.compile("([A-Za-z][A-Za-z0-9_$#]*\\.)?[A-Za-z][A-Za-z0-9_$#]*");

    /** Every name must be a (optionally schema-qualified) plain identifier, so it is safe to put into SQL. */
    public DetectionTables {
        for (String n : new String[] {event, block, rule, ruleHist, adminAudit}) {
            if (n == null || !TABLE_NAME.matcher(n).matches()) {
                throw new IllegalArgumentException("invalid detection table name '" + n + "'");
            }
        }
    }

    /**
     * @param schema owner of the tables; null or blank for none (the connection's default schema)
     * @param prefix table name prefix (see {@code aegis.jdbc.table-prefix})
     * @throws IllegalArgumentException when either value is not a safe identifier or too long; the message names the
     *         property
     */
    public static DetectionTables of(String schema, String prefix) {
        String owner = validSchema(schema);
        String p = validPrefix(prefix);
        String q = owner.isEmpty() ? "" : owner + ".";
        return new DetectionTables(q + p + "EVENT", q + p + "BLOCK", q + p + "RULE", q + p + "RULE_HIST",
                q + p + LONGEST_SUFFIX);
    }

    /**
     * Default sequence of a table's key: the table prefix (and schema) plus {@link IdTable#sequenceSuffix()}, e.g.
     * {@code OWNER.DTC_BL_SQ}. With the longest prefix it stays within 30 bytes.
     */
    public String sequence(IdTable t) {
        String b = block();
        String base = b.endsWith("BLOCK") ? b.substring(0, b.length() - "BLOCK".length()) : qualify("");
        return base + t.sequenceSuffix();
    }

    /** {@code name} with the schema of these tables in front ({@code OWNER.name}), or unchanged without a schema. */
    public String qualify(String name) {
        int dot = block().indexOf('.');
        return dot < 0 ? name : block().substring(0, dot + 1) + name;
    }

    /**
     * Renders the DDL template {@code detection/schema-oracle.sql}: {@code ${SCHEMA}} becomes {@code OWNER.} (or
     * nothing) and {@code ${PREFIX}} the table prefix. Both values are validated as in {@link #of}.
     */
    public static String renderDdl(String template, String schema, String prefix) {
        String owner = validSchema(schema);
        String p = validPrefix(prefix);
        return template.replace("${SCHEMA}", owner.isEmpty() ? "" : owner + ".").replace("${PREFIX}", p);
    }

    private static String validSchema(String schema) {
        if (schema == null || schema.isBlank()) {
            return "";
        }
        if (!IDENTIFIER.matcher(schema).matches()) {
            throw new IllegalArgumentException(SCHEMA_PROPERTY + " '" + schema
                    + "' is not a valid identifier: it must match [A-Za-z][A-Za-z0-9_$#]*");
        }
        if (schema.length() > MAX_IDENTIFIER_BYTES) {
            throw new IllegalArgumentException(SCHEMA_PROPERTY + " '" + schema + "' is longer than "
                    + MAX_IDENTIFIER_BYTES + " characters");
        }
        return schema;
    }

    private static String validPrefix(String prefix) {
        if (prefix == null || !IDENTIFIER.matcher(prefix).matches()) {
            throw new IllegalArgumentException(PREFIX_PROPERTY + " '" + prefix
                    + "' is not a valid identifier prefix: it must match [A-Za-z][A-Za-z0-9_$#]*");
        }
        if (prefix.length() > MAX_PREFIX_LENGTH) {
            throw new IllegalArgumentException(PREFIX_PROPERTY + " '" + prefix + "' is " + prefix.length()
                    + " characters; at most " + MAX_PREFIX_LENGTH + " are allowed so that " + prefix + LONGEST_SUFFIX
                    + " stays within " + MAX_IDENTIFIER_BYTES + " bytes");
        }
        return prefix;
    }

    /**
     * Wraps an ordered query for one page with ROWNUM, which every Oracle version accepts (the row-limiting clause
     * {@code OFFSET .. FETCH NEXT ..} fails with ORA-00933 on 11g and on 12c with COMPATIBLE below 12). Bind, after
     * the query's own parameters, the last row number of the page ({@code offset + size}) and then {@code offset}.
     * The result has one extra column, {@code RN__}.
     */
    public static String page(String orderedQuery) {
        return "SELECT * FROM (SELECT P__.*, ROWNUM RN__ FROM (" + orderedQuery + ") P__ WHERE ROWNUM <= ?)"
                + " WHERE RN__ > ?";
    }
}
