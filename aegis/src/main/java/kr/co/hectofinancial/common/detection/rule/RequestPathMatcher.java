package kr.co.hectofinancial.common.detection.rule;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.http.server.PathContainer;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

public final class RequestPathMatcher {

    private final PathPatternParser parser = new PathPatternParser();
    private final Map<String, PathPattern> cache = new ConcurrentHashMap<>();

    public boolean matches(List<String> patterns, String path) {
        if (patterns == null || patterns.isEmpty() || path == null) {
            return false;
        }
        PathContainer c = PathContainer.parsePath(path);
        for (String p : patterns) {
            if (pattern(p).matches(c)) {
                return true;
            }
        }
        return false;
    }

    public Optional<String> extract(List<String> patterns, String path, String variable) {
        if (patterns == null || patterns.isEmpty() || path == null || variable == null) {
            return Optional.empty();
        }
        PathContainer c = PathContainer.parsePath(path);
        for (String p : patterns) {
            PathPattern.PathMatchInfo info = pattern(p).matchAndExtract(c);
            if (info != null) {
                String v = info.getUriVariables().get(variable);
                if (v != null) {
                    return Optional.of(v);
                }
            }
        }
        return Optional.empty();
    }

    private PathPattern pattern(String p) {
        return cache.computeIfAbsent(p, parser::parse);
    }
}
