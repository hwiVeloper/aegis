package kr.co.hectofinancial.common.detection.admin;

import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest(classes = AdminTestApp.class, webEnvironment = SpringBootTest.WebEnvironment.MOCK, properties = {
        "aegis.hmac-secret=it-hmac-secret-0123456789", "aegis.admin.api-key=" + AdminItSupport.KEY,
        "spring.mvc.problemdetails.enabled=true"})
@AutoConfigureMockMvc
@org.springframework.test.annotation.DirtiesContext(classMode = org.springframework.test.annotation.DirtiesContext.ClassMode.AFTER_CLASS)
class AdminProblemDetailsIT extends AdminAdviceOrderBase {
}
