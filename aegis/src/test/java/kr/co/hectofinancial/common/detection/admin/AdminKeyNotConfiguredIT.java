package kr.co.hectofinancial.common.detection.admin;

import static kr.co.hectofinancial.common.detection.admin.AdminItSupport.BASE;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

/** R30b: enabled admin API without a configured key must fail closed, and the application must still start. */
@SpringBootTest(classes = AdminTestApp.class, webEnvironment = SpringBootTest.WebEnvironment.MOCK, properties = {
        "detection.hmac-secret=it-hmac-secret-0123456789", "detection.admin.api-key=   "})
@AutoConfigureMockMvc
@org.springframework.test.annotation.DirtiesContext(classMode = org.springframework.test.annotation.DirtiesContext.ClassMode.AFTER_CLASS)
class AdminKeyNotConfiguredIT {

    @Autowired MockMvc mvc;

    @Test
    void blankKey_everyRequest401_evenWithEmptyKeyHeader() throws Exception {
        mvc.perform(get(BASE + "/rules").header("X-Admin-Api-Key", "").header("X-Operator-Id", "op"))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("ADMIN_KEY_NOT_CONFIGURED"));
        mvc.perform(get(BASE + "/rules").header("X-Admin-Api-Key", "   ").header("X-Operator-Id", "op"))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("ADMIN_KEY_NOT_CONFIGURED"));
        mvc.perform(get(BASE + "/rules")).andExpect(status().isUnauthorized());
    }

    @Test
    void applicationOtherPathsUnaffected() throws Exception {
        mvc.perform(get("/ping")).andExpect(status().isOk());
    }
}
