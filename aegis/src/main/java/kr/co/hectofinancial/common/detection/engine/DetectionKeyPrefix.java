package kr.co.hectofinancial.common.detection.engine;

/** The Redis key prefix (ending in a separator) shared by the script runner, block writer and job lock. */
public record DetectionKeyPrefix(String value) {

    public static final String DEFAULT = "det:";

    /**
     * {@code configured} when set; else {@code det:<application name>:} with characters outside
     * {@code [A-Za-z0-9._-]} replaced by {@code _}; else {@code det:}.
     */
    public static DetectionKeyPrefix resolve(String configured, String applicationName) {
        if (configured != null && !configured.isBlank()) {
            return new DetectionKeyPrefix(configured);
        }
        if (applicationName == null || applicationName.isBlank()) {
            return new DetectionKeyPrefix(DEFAULT);
        }
        return new DetectionKeyPrefix(DEFAULT + applicationName.trim().replaceAll("[^A-Za-z0-9._-]", "_") + ":");
    }
}
