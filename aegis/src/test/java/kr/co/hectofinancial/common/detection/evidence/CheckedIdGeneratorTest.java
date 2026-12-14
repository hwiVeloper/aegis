package kr.co.hectofinancial.common.detection.evidence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class CheckedIdGeneratorTest {

    @Test
    void passesAWellFormedKeyThrough() {
        assertThat(DetectionIdGenerator.checked(t -> "BLK-2026_0001").next(IdTable.BLOCK)).isEqualTo("BLK-2026_0001");
    }

    @Test
    void rejectsKeysTheAdminApiCouldNotAddress() {
        for (String bad : new String[] {null, "", "BLK.0001", "BLK:1", "a b", "가1", "x".repeat(41)}) {
            assertThatThrownBy(() -> DetectionIdGenerator.checked(t -> bad).next(IdTable.RULE_HIST))
                    .as(String.valueOf(bad)).isInstanceOf(IdGenerationException.class).hasMessageContaining("rule-hist");
        }
    }

    @Test
    void wrapsWhateverTheApplicationThrows() {
        assertThatThrownBy(() -> DetectionIdGenerator.checked(t -> {
            throw new IllegalStateException("ORA-02289: sequence does not exist");
        }).next(IdTable.ADMIN_AUDIT)).isInstanceOf(IdGenerationException.class).hasMessageContaining("admin-audit")
                .hasRootCauseMessage("ORA-02289: sequence does not exist");
    }
}
