package kr.co.hectofinancial.common.detection.core;

public enum Dimension {
    USER("U:"), DEVICE("D:"), IP("I:");

    private final String prefix;

    Dimension(String prefix) {
        this.prefix = prefix;
    }

    public String prefix() {
        return prefix;
    }
}
