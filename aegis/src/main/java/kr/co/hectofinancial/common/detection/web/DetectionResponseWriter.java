package kr.co.hectofinancial.common.detection.web;

import kr.co.hectofinancial.common.detection.core.ResponseCode;
import kr.co.hectofinancial.common.detection.engine.Decision;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** Writes the JSON rejection body for a {@link Decision} that rejects. */
public class DetectionResponseWriter {

    static final String RATE_LIMITED_MSG = "요청이 너무 많습니다. 잠시 후 다시 시도해 주세요.";
    static final String TEMPORARILY_BLOCKED_MSG = "비정상 요청이 감지되어 일시적으로 이용이 제한되었습니다.";
    static final String BLOCKED_MSG = "비정상 요청이 감지되어 이용이 제한되었습니다. 고객센터로 문의해 주세요.";

    public void write(HttpServletResponse res, Decision d) throws IOException {
        ResponseCode code = d.code();
        res.setStatus(code.status());
        res.setContentType("application/json;charset=UTF-8");
        if (d.retryAfterSeconds() > 0) {
            res.setHeader("Retry-After", Long.toString(d.retryAfterSeconds()));
        }
        // Fixed strings only (no user input), so hand-built JSON needs no escaping.
        String body = "{\"code\":\"" + code.name() + "\",\"message\":\"" + message(code)
                + "\",\"retryAfterSeconds\":" + Math.max(0, d.retryAfterSeconds()) + "}";
        res.getOutputStream().write(body.getBytes(StandardCharsets.UTF_8));
        res.flushBuffer();
    }

    /** The fixed Korean message of a rejection code (also exposed through {@link AegisResult#message()}). */
    static String message(ResponseCode code) {
        return switch (code) {
            case RATE_LIMITED -> RATE_LIMITED_MSG;
            case TEMPORARILY_BLOCKED -> TEMPORARILY_BLOCKED_MSG;
            case BLOCKED, STEP_UP_REQUIRED -> BLOCKED_MSG;
        };
    }
}
