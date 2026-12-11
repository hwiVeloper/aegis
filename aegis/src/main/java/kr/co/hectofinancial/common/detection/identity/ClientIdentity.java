package kr.co.hectofinancial.common.detection.identity;

import kr.co.hectofinancial.common.detection.core.Dimension;

import java.util.Optional;

/** Resolved caller identity. userHash/deviceHash are HMAC hex digests, never raw values. */
public record ClientIdentity(String clientIp, String userHash, String deviceHash,
                             String appVersion, String os, String osVersion, String userAgent) {

    public Optional<String> subjectKey(Dimension d) {
        String v = switch (d) {
            case USER -> userHash;
            case DEVICE -> deviceHash;
            case IP -> clientIp;
        };
        return v == null ? Optional.empty() : Optional.of(d.prefix() + v);
    }

    public boolean hasUser() {
        return userHash != null;
    }

    public boolean hasDevice() {
        return deviceHash != null;
    }
}
