package kr.co.hectofinancial.common.detection.core;

import java.util.List;

/** One page of a result set. {@code page} is zero-based; {@code total} is the number of matching rows overall. */
public record PageResponse<T>(List<T> items, int page, int size, long total) {

    public PageResponse {
        items = List.copyOf(items);
    }
}
