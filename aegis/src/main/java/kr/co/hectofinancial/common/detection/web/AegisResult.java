package kr.co.hectofinancial.common.detection.web;

import kr.co.hectofinancial.common.detection.core.ResponseCode;
import kr.co.hectofinancial.common.detection.engine.Decision;

/**
 * Outcome of {@link AegisUserCheck#check(String)}. aegis writes no response for it: when {@link #rejected()} the
 * service answers in its own format, typically by throwing its own exception with {@link #httpStatus()} and
 * {@link #code()}.
 *
 * <p>{@code AegisUserCheck.check} 의 결과. aegis 는 응답을 쓰지 않는다. {@code rejected()} 이면 서비스가 자기 예외·응답 형식으로
 * 거절한다(상태 코드 {@code httpStatus()}, 코드 {@code code()}: RATE_LIMITED, TEMPORARILY_BLOCKED, BLOCKED).
 *
 * @param rejected          whether the request must be refused
 * @param httpStatus        429 or 403 when rejected, else 200
 * @param code              {@code RATE_LIMITED}, {@code TEMPORARILY_BLOCKED} or {@code BLOCKED} when rejected, else null
 * @param message           the fixed Korean message aegis uses in its own 429/403 bodies, else null
 * @param retryAfterSeconds seconds for a {@code Retry-After} header when positive, else 0
 */
public record AegisResult(boolean rejected, int httpStatus, String code, String message, long retryAfterSeconds) {

    private static final AegisResult ALLOWED = new AegisResult(false, 200, null, null, 0);

    /** The request proceeds. */
    public static AegisResult allowed() {
        return ALLOWED;
    }

    static AegisResult of(Decision d) {
        if (d == null || !d.rejects()) {
            return ALLOWED;
        }
        ResponseCode c = d.code();
        return new AegisResult(true, c.status(), c.name(), DetectionResponseWriter.message(c),
                Math.max(0, d.retryAfterSeconds()));
    }
}
