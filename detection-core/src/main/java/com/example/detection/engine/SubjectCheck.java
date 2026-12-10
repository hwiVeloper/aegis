package com.example.detection.engine;

import com.example.detection.core.Dimension;
import com.example.detection.core.Stage;
import java.util.List;

/** Checks to evaluate for one subject. {@code subjectKey} already carries the dimension prefix (e.g. {@code U:abc}). */
public record SubjectCheck(String subjectKey, Dimension dimension, Stage cap, List<CheckSpec> checks) {

    public SubjectCheck {
        checks = List.copyOf(checks);
    }
}
