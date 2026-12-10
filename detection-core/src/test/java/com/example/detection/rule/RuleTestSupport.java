package com.example.detection.rule;

import com.example.detection.config.DetectionProperties;
import com.example.detection.ops.DetectionScheduler;
import com.fasterxml.jackson.databind.ObjectMapper;
import javax.sql.DataSource;

final class RuleTestSupport {
    private RuleTestSupport() {
    }

    static DetectionProperties props() {
        DetectionProperties p = new DetectionProperties();
        p.afterPropertiesSet();
        return p;
    }

    static JdbcRuleProvider provider(DataSource ds, DetectionScheduler scheduler, long refreshMs) {
        return new JdbcRuleProvider(ds, new PropertiesRuleProvider(props()), new ObjectMapper(), scheduler, refreshMs);
    }
}
