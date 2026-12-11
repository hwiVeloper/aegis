package kr.co.hectofinancial.common.detection.identity;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

/** HMAC-SHA256 hasher producing lowercase hex; raw identifiers are never stored. */
public final class SubjectHasher {
    private static final String ALGORITHM = "HmacSHA256";
    private final SecretKeySpec key;

    /** @throws IllegalStateException for a missing/blank secret, so startup fails fast with a clear message */
    public SubjectHasher(String secret) {
        if (secret == null || secret.isBlank()) {
            throw new IllegalStateException("detection.hmac-secret must be set (HMAC key for CI/device hashes); "
                    + "or set detection.enabled=false");
        }
        this.key = new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), ALGORITHM);
    }

    public String hash(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(key);
            return HexFormat.of().formatHex(mac.doFinal(raw.getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
