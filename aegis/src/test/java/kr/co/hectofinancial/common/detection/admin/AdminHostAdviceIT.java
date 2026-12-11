package kr.co.hectofinancial.common.detection.admin;

import static kr.co.hectofinancial.common.detection.admin.AdminItSupport.auditRows;
import static kr.co.hectofinancial.common.detection.admin.AdminItSupport.get;
import static kr.co.hectofinancial.common.detection.admin.AdminItSupport.post;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/** The admin advice must win over a host catch-all advice and over Boot's ProblemDetails advice. */
abstract class AdminAdviceOrderBase {

    @Autowired MockMvc mvc;
    final JdbcTemplate jdbc = new JdbcTemplate(DbTestSupport.dataSource());

    @BeforeEach
    void clean() {
        DbTestSupport.truncateAll();
    }

    @Test
    void preControllerFailures_keepAdminBody_andAreAudited() throws Exception {
        mvc.perform(get("/events?size=abc")).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
        MvcResult r = mvc.perform(post("/blocks", "{\"dimension\":\"USER\",\"encryptedCi\":\"SECRETCI\"" ))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"))
                .andReturn();
        assertThat(r.getResponse().getContentAsString()).doesNotContain("SECRETCI");
        assertThat(auditRows(jdbc)).extracting(m -> m.get("ACTION_TYPE")).containsExactly("EVENT_SEARCH",
                "MANUAL_BLOCK");
    }
}

@SpringBootTest(classes = AdminHostAdviceApp.class, webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        properties = {"detection.hmac-secret=it-hmac-secret-0123456789", "detection.admin.api-key=" + AdminItSupport.KEY})
@AutoConfigureMockMvc
@org.springframework.test.annotation.DirtiesContext(classMode = org.springframework.test.annotation.DirtiesContext.ClassMode.AFTER_CLASS)
class AdminHostAdviceIT extends AdminAdviceOrderBase {
}
