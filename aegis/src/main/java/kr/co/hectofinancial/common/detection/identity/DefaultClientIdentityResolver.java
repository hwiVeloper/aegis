package kr.co.hectofinancial.common.detection.identity;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import jakarta.servlet.http.HttpServletRequest;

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
        return new ClientIdentity(
                ipResolver.resolve(req),
                userHash,
                deviceHash,
                req.getHeader(props.getAppVersionHeader()),
                req.getHeader(props.getOsHeader()),
                req.getHeader(props.getOsVersionHeader()),
                req.getHeader("User-Agent"));
    }
}
