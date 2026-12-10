package com.example.detection.block;

import com.example.detection.core.Dimension;
import java.time.Instant;

/**
 * Block history filter; every field except page/size is optional. {@code activeOnly}: TRUE = active only,
 * FALSE = released or expired only, null = all. {@code from}/{@code to} bound STARTED_AT (from inclusive, to exclusive).
 * {@code page} is zero-based.
 */
public record BlockSearch(Dimension dimension, String subjectHash, Boolean activeOnly, Instant from, Instant to,
        int page, int size) {
}
