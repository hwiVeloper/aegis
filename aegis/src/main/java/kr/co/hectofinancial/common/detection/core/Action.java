package kr.co.hectofinancial.common.detection.core;

public enum Action {
    ALLOW, WARN, THROTTLE, TEMP_BLOCK, LONG_BLOCK, MANUAL_BLOCK, REJECT, MONITOR_ONLY;

    public static Action fromStage(Stage s) {
        return switch (s) {
            case NORMAL -> ALLOW;
            case WARN -> WARN;
            case THROTTLE -> THROTTLE;
            case TEMP_BLOCK -> TEMP_BLOCK;
            case LONG_BLOCK -> LONG_BLOCK;
            case MANUAL_BLOCK -> MANUAL_BLOCK;
        };
    }
}
