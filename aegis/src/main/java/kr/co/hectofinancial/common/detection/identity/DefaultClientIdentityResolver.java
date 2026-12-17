package kr.co.hectofinancial.common.detection.identity;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.core.Dimension;
import jakarta.servlet.http.HttpServletRequest;
import kr.co.hectofinancial.common.detection.ops.LogThrottle;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class DefaultClientIdentityResolver implements ClientIdentityResolver {
    private static final Logger LOG = LoggerFactory.getLogger(DefaultClientIdentityResolver.class);

    private final SubjectHasher hasher;
    private final ClientIpResolver ipResolver;
    private final DetectionProperties.Identity props;
    private final EncryptedCiResolver ciResolver;
    private final LogThrottle ciFailures = new LogThrottle(Clock.systemUTC());

    /** CI taken from the request attribute named by {@code props.getEncryptedCiAttribute()}. */
    public DefaultClientIdentityResolver(SubjectHasher hasher, ClientIpResolver ipResolver,
                                         DetectionProperties.Identity props) {
        this(hasher, ipResolver, props, new AttributeEncryptedCiResolver(props.getEncryptedCiAttribute()));
    }

    public DefaultClientIdentityResolver(SubjectHasher hasher, ClientIpResolver ipResolver,
                                         DetectionProperties.Identity props, EncryptedCiResolver ciResolver) {
        this.hasher = hasher;
        this.ipResolver = ipResolver;
        this.props = props;
        this.ciResolver = ciResolver;
    }

    @Override
    public ClientIdentity resolve(HttpServletRequest req) {
        return identity(req, hashedCi(req));
    }

    /** Never consults the {@link EncryptedCiResolver}: a CI parsed before authentication would be unverified. */
    @Override
    public ClientIdentity resolvePreAuth(HttpServletRequest req) {
        return identity(req, null);
    }

    /** DEVICE: the device id header; USER: what the {@link EncryptedCiResolver} returns (null if it throws). */
    @Override
    public String rawSubject(HttpServletRequest req, Dimension d) {
        return switch (d) {
            case DEVICE -> deviceId(req);
            case USER -> rawCi(req);
            case IP -> null;
        };
    }

    private String rawCi(HttpServletRequest req) {
        try {
            return ciResolver.resolve(req);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private ClientIdentity identity(HttpServletRequest req, String userHash) {
        String deviceHash = hasher.hash(deviceId(req));
        return new ClientIdentity(ipResolver.resolve(req), userHash, deviceHash, evidenceHeaders(req),
                missingHeaders(req), req.getHeader("User-Agent"));
    }

    /** Hash of the CI, or null when there is none or the host's resolver failed (USER dimension skipped, fail-open). */
    private String hashedCi(HttpServletRequest req) {
        try {
            return hasher.hash(ciResolver.resolve(req));
        } catch (RuntimeException e) {
            long suppressed = ciFailures.tryAcquire("encrypted-ci-resolver");
            if (suppressed >= 0) {
                // class name only: the message of a host exception may contain the CI or token
                LOG.warn("EncryptedCiResolver failed ({}), USER dimension skipped for the request{}",
                        e.getClass().getName(), LogThrottle.suffix(suppressed));
            }
            return null;
        }
    }

    private Map<String, String> evidenceHeaders(HttpServletRequest req) {
        List<String> names = props.getEvidenceHeaders();
        if (names == null || names.isEmpty()) {
            return Map.of();
        }
        Map<String, String> out = new LinkedHashMap<>();
        for (String name : names) {
            String v = ClientHeaders.sanitize(req.getHeader(name));
            if (v != null && !v.isBlank()) {
                out.put(name, v);
            }
        }
        return out;
    }

    /** The value of the first configured device-id header that has one (headers differ per channel: app, web view). */
    private String deviceId(HttpServletRequest req) {
        List<String> names = props.getDeviceIdHeader();
        if (names == null) {
            return null;
        }
        for (String name : names) {
            String v = req.getHeader(name);
            if (v != null && !v.isBlank()) {
                return v;
            }
        }
        return null;
    }

    private List<String> missingHeaders(HttpServletRequest req) {
        List<String> names = props.getRequiredHeaders();
        boolean deviceMissing = props.isRequireDeviceId() && deviceId(req) == null;
        if ((names == null || names.isEmpty()) && !deviceMissing) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (String name : names == null ? List.<String>of() : names) {
            String v = req.getHeader(name);
            if (v == null || v.isBlank()) {
                out.add(name);
            }
        }
        if (deviceMissing) {
            out.add(String.join("|", props.getDeviceIdHeader()));
        }
        return out;
    }
}
