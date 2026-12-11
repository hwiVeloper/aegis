package kr.co.hectofinancial.common.detection.admin;

import org.springframework.http.HttpStatus;

/** A failure with a fixed, safe client message and HTTP status. */
public class AdminException extends RuntimeException {

    private final HttpStatus status;
    private final String code;

    private AdminException(HttpStatus status, String code, String message) {
        super(message);
        this.status = status;
        this.code = code;
    }

    public HttpStatus status() {
        return status;
    }

    public String code() {
        return code;
    }

    public static AdminException notFound(String what) {
        return new AdminException(HttpStatus.NOT_FOUND, "NOT_FOUND", what + " not found");
    }

    public static AdminException unavailable(String feature) {
        return new AdminException(HttpStatus.SERVICE_UNAVAILABLE, "FEATURE_UNAVAILABLE",
                feature + " is not available in this deployment");
    }

    public static AdminException denied() {
        return new AdminException(HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "admin access was not established");
    }
}
