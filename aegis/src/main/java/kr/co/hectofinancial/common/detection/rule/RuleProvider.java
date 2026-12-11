package kr.co.hectofinancial.common.detection.rule;

import kr.co.hectofinancial.common.detection.core.RuleId;
import java.util.List;

public interface RuleProvider {

    RuleDefinition get(RuleId id);

    List<RuleDefinition> all();
}
