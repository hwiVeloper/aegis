package kr.co.hectofinancial.common.detection.core;

public enum ResponseCode {
    RATE_LIMITED(429), TEMPORARILY_BLOCKED(429), BLOCKED(403), STEP_UP_REQUIRED(401);

    private final int status;

    ResponseCode(int status) {
        this.status = status;
    }

    public int status() {
        return status;
    }
}
