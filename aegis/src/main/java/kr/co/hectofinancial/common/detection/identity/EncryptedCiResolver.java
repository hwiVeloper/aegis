package kr.co.hectofinancial.common.detection.identity;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Extension point that supplies the encrypted CI (customer identifier) of the caller, so detection can count per
 * customer (USER dimension). Define a bean of this type to take the CI from the host's own authentication, e.g. the
 * Spring Security principal or a JWT claim; without one the CI is read from a request attribute
 * ({@link AttributeEncryptedCiResolver}).
 *
 * <p>Called only for requests that have finished authentication (from the MVC interceptor, after the host's security
 * filters), never in the pre-authentication filter. Return only a value from a verified source. Return {@code null}
 * when there is none; if it throws, the USER dimension is skipped for that request (fail-open).
 *
 * <p>인증이 끝난 요청에서만 호출된다. 검증된 출처의 값만 돌려줄 것. 없으면 null, 예외 시 USER 차원을 건너뛴다.
 */
public interface EncryptedCiResolver {

    /** The verified encrypted CI of the authenticated request, or {@code null}. */
    String resolve(HttpServletRequest request);
}
