package kr.co.hectofinancial.common.detection.admin;

import static org.assertj.core.api.Assertions.assertThat;

import kr.co.hectofinancial.common.detection.evidence.IdGenerationException;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

class AdminExceptionHandlerTest {

    @Test
    void idGenerationFailureIsAnInternalErrorWithoutDetails() {
        AdminExceptionHandler.Outcome o = AdminExceptionHandler.classify(
                new IdGenerationException("cannot read sequence OWNER.DTC_BL_SQ: ORA-02289"));
        assertThat(o.status()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR);
        assertThat(o.message()).doesNotContain("DTC_BL_SQ").doesNotContain("ORA-");
    }
}
