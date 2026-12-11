package kr.co.hectofinancial.common.detection.admin;

import static kr.co.hectofinancial.common.detection.admin.AdminItSupport.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(classes = AdminTestApp.class, webEnvironment = SpringBootTest.WebEnvironment.MOCK, properties = {
        "detection.hmac-secret=it-hmac-secret-0123456789", "detection.admin.enabled=false",
        "detection.admin.api-key=" + AdminItSupport.KEY})
@AutoConfigureMockMvc
@org.springframework.test.annotation.DirtiesContext(classMode = org.springframework.test.annotation.DirtiesContext.ClassMode.AFTER_CLASS)
class AdminDisabledIT {

    @Autowired MockMvc mvc;
    @Autowired ApplicationContext ctx;

    @Test
    void adminDisabled_404() throws Exception {
        mvc.perform(get("/rules")).andExpect(status().isNotFound());
        assertThat(ctx.getBeanNamesForType(DetectionAdminController.class)).isEmpty();
        assertThat(ctx.getBeanNamesForType(AdminAccessFilter.class)).isEmpty();
        assertThat(ctx.getBeanNamesForType(org.springframework.boot.web.servlet.FilterRegistrationBean.class))
                .doesNotContain("detectionAdminAccessFilter");
    }
}
