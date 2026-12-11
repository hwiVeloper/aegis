package kr.co.hectofinancial.common.detection.rule;

import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.ops.DetectionScheduler;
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
        return new JdbcRuleProvider(ds, DbTestSupport.tables(), new PropertiesRuleProvider(props()), scheduler, refreshMs,
                new kr.co.hectofinancial.common.detection.ops.DetectionActivation());
    }
}
