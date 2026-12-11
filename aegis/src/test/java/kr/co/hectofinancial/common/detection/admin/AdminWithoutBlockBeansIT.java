package kr.co.hectofinancial.common.detection.admin;

import static kr.co.hectofinancial.common.detection.admin.AdminItSupport.auditRows;
import static kr.co.hectofinancial.common.detection.admin.AdminItSupport.get;
import static kr.co.hectofinancial.common.detection.admin.AdminItSupport.post;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import kr.co.hectofinancial.common.detection.block.BlockService;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

/** R30h: no BlockService (no detection Redis nodes) -> block endpoints 503, rule endpoints keep working. */
@SpringBootTest(classes = AdminNoRedisApp.class, webEnvironment = SpringBootTest.WebEnvironment.MOCK, properties = {
        "detection.hmac-secret=it-hmac-secret-0123456789", "detection.admin.api-key=" + AdminItSupport.KEY})
@AutoConfigureMockMvc
@org.springframework.test.annotation.DirtiesContext(classMode = org.springframework.test.annotation.DirtiesContext.ClassMode.AFTER_CLASS)
class AdminWithoutBlockBeansIT {

    @Autowired MockMvc mvc;
    @Autowired ApplicationContext ctx;
    final JdbcTemplate jdbc = new JdbcTemplate(DbTestSupport.dataSource());

    @BeforeEach
    void clean() {
        DbTestSupport.truncateAll();
    }

    @Test
    void blocks503_rulesAndEventsWork() throws Exception {
        assertThat(ctx.getBeanNamesForType(BlockService.class)).isEmpty();
        mvc.perform(get("/blocks")).andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("FEATURE_UNAVAILABLE"));
        mvc.perform(post("/blocks", "{\"dimension\":\"IP\",\"ip\":\"1.2.3.4\",\"reason\":\"r\"}"))
                .andExpect(status().isServiceUnavailable());
        mvc.perform(post("/blocks/1/release", "{\"reason\":\"r\"}")).andExpect(status().isServiceUnavailable());
        mvc.perform(get("/rules")).andExpect(status().isOk());
        mvc.perform(get("/events")).andExpect(status().isOk());
        assertThat(auditRows(jdbc)).extracting(m -> m.get("RESULT")).containsExactly("UNAVAILABLE", "UNAVAILABLE",
                "UNAVAILABLE", "OK", "OK");
    }
}
