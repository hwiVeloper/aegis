package kr.co.hectofinancial.common.detection.engine;

import java.util.List;

/** Stricter-of-all-nodes outcome; {@code succeededNodes == 0} means detection is unavailable (fail-open). */
public record MergedResult(List<SubjectResult> subjects, int succeededNodes) {

    public MergedResult {
        subjects = List.copyOf(subjects);
    }

    public boolean failed() {
        return succeededNodes == 0;
    }
}
