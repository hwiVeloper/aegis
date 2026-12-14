package kr.co.hectofinancial.common.detection.evidence;

/** The tables whose key the library numbers from a sequence ({@code aegis.jdbc.id}). */
public enum IdTable {
    BLOCK("BL_SQ", "block"),
    RULE_HIST("RH_SQ", "rule-hist"),
    ADMIN_AUDIT("AA_SQ", "admin-audit");

    private final String sequenceSuffix;
    private final String propertyName;

    IdTable(String sequenceSuffix, String propertyName) {
        this.sequenceSuffix = sequenceSuffix;
        this.propertyName = propertyName;
    }

    /** Appended to the table prefix for the default sequence name, e.g. {@code DTC_BL_SQ}. */
    public String sequenceSuffix() {
        return sequenceSuffix;
    }

    /** Key under {@code aegis.jdbc.id.tables}. */
    public String propertyName() {
        return propertyName;
    }
}
