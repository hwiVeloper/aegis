package kr.co.hectofinancial.common.detection.evidence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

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
                .hasMessageContaining("detection.jdbc.table-prefix");
    }

    @Test
    void nullPrefix_fails() {
        assertThatThrownBy(() -> DetectionTables.of("", null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("detection.jdbc.table-prefix");
    }

    @Test
    void nineteenCharPrefix_isTheLongestAllowed() {
        String p19 = "ABCDEFGHIJKLMNOPQR_";
        assertThat(p19).hasSize(19);
        DetectionTables t = DetectionTables.of("", p19);
        assertThat(t.adminAudit()).hasSize(30);
        assertThatThrownBy(() -> DetectionTables.of("", p19 + "X"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("detection.jdbc.table-prefix")
                .hasMessageContaining("19");
    }

    @ParameterizedTest
    @ValueSource(strings = {"a.b", "1OWNER", "OWN ER", "OWN;DROP", "OWN\"", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
    void invalidSchema_failsWithPropertyName(String schema) {
        assertThatThrownBy(() -> DetectionTables.of(schema, "DTC_"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("detection.jdbc.schema");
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
}
