package kr.co.hectofinancial.common.detection.admin.dto;

import kr.co.hectofinancial.common.detection.core.Dimension;

/**
 * Operator block request. USER: exactly one of {@code subjectHash} (64 lowercase hex) or {@code encryptedCi} (hashed
 * server-side, never stored). DEVICE: {@code subjectHash}. IP: {@code ip}. {@code durationMinutes} null = no end.
 */
public record ManualBlockRequest(Dimension dimension, String subjectHash, String encryptedCi, String ip,
        Long durationMinutes, String reason) {
}
