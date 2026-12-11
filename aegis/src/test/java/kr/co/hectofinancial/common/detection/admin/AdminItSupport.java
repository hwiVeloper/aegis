package kr.co.hectofinancial.common.detection.admin;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

import java.util.List;
import java.util.Map;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** Shared request/DB helpers of the admin ITs. */
final class AdminItSupport {

    static final String BASE = "/internal/detection";
    static final String KEY = "it-admin-key-0123456789";

    private AdminItSupport() {
    }

    static MockHttpServletRequestBuilder call(HttpMethod m, String path, String body) {
        MockHttpServletRequestBuilder b = request(m, BASE + path).header("X-Admin-Api-Key", KEY)
                .header("X-Operator-Id", "op-kim").with(r -> {
                    r.setRemoteAddr("127.0.0.1");
                    return r;
                });
        if (body != null) {
            b.contentType(MediaType.APPLICATION_JSON).content(body);
        }
        return b;
    }

    static MockHttpServletRequestBuilder raw(String url) {
        return org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get(url);
    }

    static MockHttpServletRequestBuilder get(String path) {
        return call(HttpMethod.GET, path, null);
    }

    static MockHttpServletRequestBuilder post(String path, String body) {
        return call(HttpMethod.POST, path, body);
    }

    static List<Map<String, Object>> auditRows(JdbcTemplate jdbc) {
        return jdbc.queryForList("SELECT * FROM DTC_ADMIN_AUDIT ORDER BY AUDIT_ID");
    }

    /** All audit columns of all rows joined, to assert something never appears anywhere. */
    static String auditDump(JdbcTemplate jdbc) {
        StringBuilder sb = new StringBuilder();
        for (Map<String, Object> row : auditRows(jdbc)) {
            sb.append(row.values()).append('\n');
        }
        return sb.toString();
    }
}
