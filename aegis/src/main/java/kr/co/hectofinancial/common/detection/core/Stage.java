package kr.co.hectofinancial.common.detection.core;

public enum Stage {
    NORMAL(0), WARN(1), THROTTLE(2), TEMP_BLOCK(3), LONG_BLOCK(4), MANUAL_BLOCK(5);

    private final int level;

    Stage(int level) {
        this.level = level;
    }

    public int level() {
        return level;
    }

    public static Stage ofLevel(int level) {
        for (Stage s : values()) {
            if (s.level == level) {
                return s;
            }
        }
        throw new IllegalArgumentException("Unknown stage level: " + level);
    }

    public boolean isBlock() {
        return this == TEMP_BLOCK || this == LONG_BLOCK || this == MANUAL_BLOCK;
    }
}
