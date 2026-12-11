package kr.co.hectofinancial.common.detection.engine;

import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.Stage;
import java.util.List;

/** Checks to evaluate for one subject. {@code subjectKey} already carries the dimension prefix (e.g. {@code U:abc}). */
public record SubjectCheck(String subjectKey, Dimension dimension, Stage cap, List<CheckSpec> checks) {

    public SubjectCheck {
        checks = List.copyOf(checks);
    }
}
