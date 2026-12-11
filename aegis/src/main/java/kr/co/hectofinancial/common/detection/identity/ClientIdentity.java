package kr.co.hectofinancial.common.detection.identity;

import kr.co.hectofinancial.common.detection.core.Dimension;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Resolved caller identity. userHash/deviceHash are HMAC hex digests, never raw values. {@code clientHeaders} holds the
 * sanitised {@code evidence-headers} values in configured order (absent headers have no key); {@code missingHeaders}
 * the {@code required-headers} that are absent or blank, in configured order.
 */
public record ClientIdentity(String clientIp, String userHash, String deviceHash, Map<String, String> clientHeaders,
                             List<String> missingHeaders, String userAgent) {

    public ClientIdentity {
        clientHeaders = clientHeaders == null || clientHeaders.isEmpty() ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(clientHeaders));
        missingHeaders = missingHeaders == null ? List.of() : List.copyOf(missingHeaders);
    }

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
