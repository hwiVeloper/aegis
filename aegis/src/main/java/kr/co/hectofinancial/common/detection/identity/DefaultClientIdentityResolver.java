package kr.co.hectofinancial.common.detection.identity;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import jakarta.servlet.http.HttpServletRequest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class DefaultClientIdentityResolver implements ClientIdentityResolver {
    private final SubjectHasher hasher;
    private final ClientIpResolver ipResolver;
    private final DetectionProperties.Identity props;

    public DefaultClientIdentityResolver(SubjectHasher hasher, ClientIpResolver ipResolver,
                                         DetectionProperties.Identity props) {
        this.hasher = hasher;
        this.ipResolver = ipResolver;
        this.props = props;
    }

    @Override
    public ClientIdentity resolve(HttpServletRequest req) {
        Object ci = req.getAttribute(props.getEncryptedCiAttribute());
        String userHash = ci instanceof String s ? hasher.hash(s) : null;
        String deviceHash = hasher.hash(req.getHeader(props.getDeviceIdHeader()));
        return new ClientIdentity(ipResolver.resolve(req), userHash, deviceHash, evidenceHeaders(req),
                missingHeaders(req), req.getHeader("User-Agent"));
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

    private List<String> missingHeaders(HttpServletRequest req) {
        List<String> names = props.getRequiredHeaders();
        if (names == null || names.isEmpty()) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (String name : names) {
            String v = req.getHeader(name);
            if (v == null || v.isBlank()) {
                out.add(name);
            }
        }
        return out;
    }
}
