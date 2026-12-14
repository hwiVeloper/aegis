package kr.co.hectofinancial.common.detection.evidence;

/**
 * A row key could not be made: the sequence is missing or not readable, or its value no longer fits the format of
 * {@code aegis.jdbc.id}. An operations problem, not a client error: the admin API answers it as an internal error
 * and does not echo the message (which names the sequence and the database cause).
 */
public class IdGenerationException extends RuntimeException {

    public IdGenerationException(String message) {
        super(message);
    }

    public IdGenerationException(String message, Throwable cause) {
        super(message, cause);
    }
}
