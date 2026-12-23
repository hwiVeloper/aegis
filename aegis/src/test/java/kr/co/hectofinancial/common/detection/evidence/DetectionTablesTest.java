package kr.co.hectofinancial.common.detection.evidence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.jdbc.core.JdbcTemplate;

class DetectionTablesTest {

    @Test
    void prefixOnly_namesEveryTable() {
        DetectionTables t = DetectionTables.of("", "TB_DTC_");
        assertThat(t.event()).isEqualTo("TB_DTC_EVENT");
        assertThat(t.block()).isEqualTo("TB_DTC_BLOCK");
        assertThat(t.rule()).isEqualTo("TB_DTC_RULE");
        assertThat(t.ruleHist()).isEqualTo("TB_DTC_RULE_HIST");
        assertThat(t.adminAudit()).isEqualTo("TB_DTC_ADMIN_AUDIT");
    }

    @Test
    void schema_qualifiesEveryTable() {
        DetectionTables t = DetectionTables.of("OWN", "TB_DTC_");
        assertThat(t.ruleHist()).isEqualTo("OWN.TB_DTC_RULE_HIST");
        assertThat(t.event()).isEqualTo("OWN.TB_DTC_EVENT");
        assertThat(t.adminAudit()).isEqualTo("OWN.TB_DTC_ADMIN_AUDIT");
    }

    @Test
    void nullSchema_isNoSchema() {
        assertThat(DetectionTables.of(null, "DTC_").event()).isEqualTo("DTC_EVENT");
    }

    @ParameterizedTest
    @ValueSource(strings = {"tb-x", "1A", "A;DROP", "A B", "A.B", "AAAAAAAAAAAAAAAAAAAA", ""})
    void invalidPrefix_failsWithPropertyName(String prefix) {
        assertThatThrownBy(() -> DetectionTables.of("", prefix))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("aegis.jdbc.table-prefix");
    }

    @Test
    void nullPrefix_fails() {
        assertThatThrownBy(() -> DetectionTables.of("", null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("aegis.jdbc.table-prefix");
    }

    @Test
    void nineteenCharPrefix_isTheLongestAllowed() {
        String p19 = "ABCDEFGHIJKLMNOPQR_";
        assertThat(p19).hasSize(19);
        DetectionTables t = DetectionTables.of("", p19);
        assertThat(t.adminAudit()).hasSize(30);
        assertThatThrownBy(() -> DetectionTables.of("", p19 + "X"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("aegis.jdbc.table-prefix")
                .hasMessageContaining("19");
    }

    @ParameterizedTest
    @ValueSource(strings = {"a.b", "1OWNER", "OWN ER", "OWN;DROP", "OWN\"", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
    void invalidSchema_failsWithPropertyName(String schema) {
        assertThatThrownBy(() -> DetectionTables.of(schema, "DTC_"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("aegis.jdbc.schema");
    }

    @Test
    void lowerCaseAndOracleSpecials_areAccepted() {
        assertThat(DetectionTables.of("own$1", "tb#_").event()).isEqualTo("own$1.tb#_EVENT");
    }

    @Test
    void renderDdl_substitutesSchemaAndPrefix() {
        String template = "CREATE TABLE ${SCHEMA}${PREFIX}EVENT (X NUMBER, CONSTRAINT ${PREFIX}EV_PK PRIMARY KEY (X));";
        assertThat(DetectionTables.renderDdl(template, "", "TB_"))
                .isEqualTo("CREATE TABLE TB_EVENT (X NUMBER, CONSTRAINT TB_EV_PK PRIMARY KEY (X));");
        assertThat(DetectionTables.renderDdl(template, "OWN", "TB_"))
                .isEqualTo("CREATE TABLE OWN.TB_EVENT (X NUMBER, CONSTRAINT TB_EV_PK PRIMARY KEY (X));");
        assertThatThrownBy(() -> DetectionTables.renderDdl(template, "", "A;DROP"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void directConstruction_rejectsUnsafeNames() {
        assertThatThrownBy(() -> new DetectionTables("X; DROP TABLE Y", "B", "R", "H", "A"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new DetectionTables("E", "B", "R", "H", null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(new DetectionTables("OWN.E", "B", "R", "H", "A").event()).isEqualTo("OWN.E");
    }

    @Test
    void defaultSequencesFollowPrefix() {
        DetectionTables t = DetectionTables.of("", "TB_DTC_");
        assertThat(t.sequence(IdTable.BLOCK)).isEqualTo("TB_DTC_BL_SQ");
        assertThat(t.sequence(IdTable.RULE_HIST)).isEqualTo("TB_DTC_RH_SQ");
        assertThat(t.sequence(IdTable.ADMIN_AUDIT)).isEqualTo("TB_DTC_AA_SQ");
    }

    @Test
    void qualifiesSequenceWithSchema() {
        DetectionTables t = DetectionTables.of("OWNER", "DTC_");
        assertThat(t.sequence(IdTable.RULE_HIST)).isEqualTo("OWNER.DTC_RH_SQ");
        assertThat(t.qualify("SQ_BLOCK")).isEqualTo("OWNER.SQ_BLOCK");
        assertThat(DetectionTables.of("", "DTC_").qualify("SQ_BLOCK")).isEqualTo("SQ_BLOCK");
    }

    @Test
    void longestPrefixKeepsSequenceWithin30Bytes() {
        String p = "P".repeat(DetectionTables.MAX_PREFIX_LENGTH);
        for (IdTable id : IdTable.values()) {
            assertThat(DetectionTables.of("", p).sequence(id).length()).isLessThanOrEqualTo(30);
        }
    }

    @Test
    void ddlCreatesThreeSequences() {
        String ddl = DbTestSupport.renderedDdl("", "DTC_");
        assertThat(ddl).contains("CREATE SEQUENCE DTC_BL_SQ", "CREATE SEQUENCE DTC_RH_SQ", "CREATE SEQUENCE DTC_AA_SQ");
    }

    @Test
    void ddlUsesUniqueIndexesAndNoIdentity() {
        String ddl = DbTestSupport.renderedDdl("", "DTC_");
        assertThat(ddl).doesNotContain("PRIMARY KEY", "IDENTITY", "NUMBER GENERATED");
        assertThat(ddl).contains("CREATE UNIQUE INDEX DTC_EV_PK ON DTC_EVENT (EVENT_ID)",
                "CREATE UNIQUE INDEX DTC_BL_PK ON DTC_BLOCK (BLOCK_ID)", "CREATE UNIQUE INDEX DTC_RU_PK ON DTC_RULE (RULE_ID)",
                "CREATE UNIQUE INDEX DTC_RH_PK ON DTC_RULE_HIST (HIST_ID)",
                "CREATE UNIQUE INDEX DTC_AA_PK ON DTC_ADMIN_AUDIT (AUDIT_ID)", "BLOCK_ID VARCHAR2(40) NOT NULL",
                "HIST_ID VARCHAR2(40) NOT NULL", "AUDIT_ID VARCHAR2(40) NOT NULL");
    }

    /**
     * Every event search has an OCCURRED_AT range and the purge deletes by OCCURRED_AT alone, so one index led by
     * OCCURRED_AT serves both; searches by subject have their own.
     */
    @Test
    void ddlIndexesEventByTimeAndBySubjectOnly() {
        assertThat(DbTestSupport.renderedDdl("", "DTC_").lines()
                .filter(l -> l.startsWith("CREATE") && l.contains(" ON DTC_EVENT ")))
                .containsExactly("CREATE UNIQUE INDEX DTC_EV_PK ON DTC_EVENT (EVENT_ID);",
                        "CREATE INDEX DTC_EV_IX1 ON DTC_EVENT (OCCURRED_AT, RULE_ID);",
                        "CREATE INDEX DTC_EV_IX2 ON DTC_EVENT (SUBJECT_HASH, OCCURRED_AT);");
    }

    @Test
    void ddlCommentsEveryColumn() {
        JdbcTemplate jdbc = new JdbcTemplate(DbTestSupport.dataSource("OWNC", "CMT_"));
        String from = " FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = 'OWNC'";
        assertThat(jdbc.queryForObject("SELECT COUNT(DISTINCT TABLE_NAME)" + from, Integer.class)).isEqualTo(5);
        List<String> missing = jdbc.queryForList("SELECT TABLE_NAME || '.' || COLUMN_NAME" + from
                + " AND (REMARKS IS NULL OR TRIM(REMARKS) = '')", String.class);
        assertThat(missing).isEmpty();
    }

    /** One line each, so they can be picked out for existing tables; sqlplus reads an ampersand as a variable. */
    @Test
    void ddlComments_areSingleLineAndSafeForSqlplus() {
        assertThat(DbTestSupport.renderedDdl("", "DTC_").lines().filter(l -> l.contains("COMMENT ON")))
                .isNotEmpty()
                .allMatch(l -> l.matches("COMMENT ON COLUMN DTC_[A-Z_]+\\.[A-Z_]+ IS '[^';&]+';"));
    }
}
