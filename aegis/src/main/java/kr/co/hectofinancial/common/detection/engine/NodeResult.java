package kr.co.hectofinancial.common.detection.engine;

import java.util.List;

/** All subject results produced by one Redis write node. */
public record NodeResult(String nodeName, List<SubjectResult> subjects) {

    public NodeResult {
        subjects = List.copyOf(subjects);
    }
}
