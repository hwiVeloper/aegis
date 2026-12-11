package kr.co.hectofinancial.common.detection.rule;

import kr.co.hectofinancial.common.detection.core.RuleMode;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.LinkedHashMap;
import java.util.Map;

/** JSON helpers for PARAMS_JSON and the BEFORE/AFTER snapshots of the RULE_HIST table. */
final class RuleJson {

    private final ObjectMapper mapper;

    /** Private mapper (never the host's): null fields omitted, unknown properties rejected (R22). */
    RuleJson() {
        this.mapper = new ObjectMapper().setSerializationInclusion(JsonInclude.Include.NON_NULL)
                .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, true);
    }

    String params(RuleParams p) {
        if (p == null) {
            return null;
        }
        try {
            return mapper.writeValueAsString(p);
        } catch (Exception e) {
            throw new IllegalStateException("cannot serialize rule params", e);
        }
    }

    RuleParams params(String json) {
        if (json == null || json.isBlank()) {
            return null;
        }
        try {
            return mapper.readValue(json, RuleParams.class);
        } catch (Exception e) {
            throw new IllegalStateException("invalid PARAMS_JSON: " + e.getMessage(), e);
        }
    }

    String snapshot(boolean enabled, RuleMode mode, long threshold, long windowSeconds, RuleParams params) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("enabled", enabled);
        m.put("mode", mode.name());
        m.put("threshold", threshold);
        m.put("windowSeconds", windowSeconds);
        m.put("params", params);
        try {
            return mapper.writeValueAsString(m);
        } catch (Exception e) {
            throw new IllegalStateException("cannot serialize rule snapshot", e);
        }
    }

    String snapshot(RuleDefinition d) {
        return snapshot(d.enabled(), d.mode(), d.threshold(), d.windowSeconds(), d.params());
    }
}
