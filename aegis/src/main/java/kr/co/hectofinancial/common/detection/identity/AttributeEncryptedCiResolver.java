package kr.co.hectofinancial.common.detection.identity;

import jakarta.servlet.http.HttpServletRequest;

/** Default {@link EncryptedCiResolver}: the host's authentication stores the CI string as a request attribute. */
public final class AttributeEncryptedCiResolver implements EncryptedCiResolver {

    private final String attributeName;

    public AttributeEncryptedCiResolver(String attributeName) {
        this.attributeName = attributeName;
    }

    @Override
    public String resolve(HttpServletRequest request) {
        return request.getAttribute(attributeName) instanceof String s ? s : null;
    }
}
