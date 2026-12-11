package kr.co.hectofinancial.common.detection.rule;

import kr.co.hectofinancial.common.detection.core.RuleId;
import java.util.List;
import org.springframework.web.util.pattern.PathPatternParser;

/** R20 checks, shared by the admin service (before writing) and the provider (for every row it loads). */
final class RuleValidator {

    private RuleValidator() {
    }

    static void validate(RuleDefinition d) {
        if (d.threshold() < 0) {
            throw new IllegalArgumentException("threshold must be >= 0");
        }
        if (d.windowSeconds() < 1) {
            throw new IllegalArgumentException("windowSeconds must be >= 1");
        }
        RuleParams p = d.params();
        if (p == null) {
            return;
        }
        PathPatternParser parser = new PathPatternParser();
        checkPatterns(parser, "pathPatterns", p.pathPatterns());
        checkPatterns(parser, "headerExemptPaths", p.headerExemptPaths());
        if (d.id() == RuleId.R05 && p.pathPatterns() != null && !p.pathPatterns().isEmpty()
                && (p.idVariable() == null || p.idVariable().isBlank())) {
            throw new IllegalArgumentException("idVariable must not be blank for R05 when pathPatterns are set");
        }
        if (d.id() == RuleId.R06) {
            if (p.samples() != null && p.samples() < 2) {
                throw new IllegalArgumentException("samples must be >= 2");
            }
            if (p.cvThreshold() != null && !(p.cvThreshold() > 0)) {
                throw new IllegalArgumentException("cvThreshold must be > 0");
            }
            if (p.maxMeanMs() != null && p.maxMeanMs() <= 0) {
                throw new IllegalArgumentException("maxMeanMs must be > 0");
            }
        }
    }

    private static void checkPatterns(PathPatternParser parser, String field, List<String> patterns) {
        if (patterns == null) {
            return;
        }
        for (String p : patterns) {
            try {
                parser.parse(p);
            } catch (RuntimeException e) {
                throw new IllegalArgumentException("invalid path pattern in " + field + ": '" + p + "' ("
                        + e.getMessage() + ")");
            }
        }
    }
}
