package kr.co.hectofinancial.common.detection.engine;

import kr.co.hectofinancial.common.detection.core.Action;
import kr.co.hectofinancial.common.detection.core.ResponseCode;

/**
 * Outcome for a request. {@code code == null} means the request proceeds (ALLOW or WARN). {@code deferrable} marks a
 * pre-auth rejection caused only by a DEVICE-dimension throttle (R35): the web layer parks it, lets the request reach
 * the post-auth phase so the USER dimension is counted too, and then applies the stricter of both.
 */
public record Decision(Action action, ResponseCode code, long retryAfterSeconds, boolean deferrable) {

    private static final Decision ALLOW = new Decision(Action.ALLOW, null, 0);

    public Decision(Action action, ResponseCode code, long retryAfterSeconds) {
        this(action, code, retryAfterSeconds, false);
    }

    public static Decision allow() {
        return ALLOW;
    }

    public boolean rejects() {
        return code != null;
    }

    Decision asDeferrable() {
        return new Decision(action, code, retryAfterSeconds, true);
    }
}
