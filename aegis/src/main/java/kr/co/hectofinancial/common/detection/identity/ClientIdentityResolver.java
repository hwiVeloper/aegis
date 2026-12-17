package kr.co.hectofinancial.common.detection.identity;

import kr.co.hectofinancial.common.detection.core.Dimension;
import jakarta.servlet.http.HttpServletRequest;

public interface ClientIdentityResolver {

    /** Full identity of an authenticated request (post-auth interceptor); includes the USER hash when a CI is known. */
    ClientIdentity resolve(HttpServletRequest req);

    /**
     * Identity before authentication (pre-auth filter): never contains a USER hash. The default derives it from
     * {@link #resolve} and drops the user hash; implementations that can avoid looking up the CI at all should
     * override it (as {@link DefaultClientIdentityResolver} does).
     */
    default ClientIdentity resolvePreAuth(HttpServletRequest req) {
        ClientIdentity id = resolve(req);
        return new ClientIdentity(id.clientIp(), null, id.deviceHash(), id.clientHeaders(), id.missingHeaders(),
                id.userAgent());
    }

    /**
     * The raw value behind the USER or DEVICE subject of {@code req}, used only to build the alert label of a
     * {@link SubjectLabeler} (never stored or logged); {@code null} when unknown, for IP, or when not supported. The
     * default returns {@code null}: a custom resolver that wants labels overrides it.
     */
    default String rawSubject(HttpServletRequest req, Dimension d) {
        return null;
    }
}
