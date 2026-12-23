package kr.co.hectofinancial.common.detection.rule;

import kr.co.hectofinancial.common.detection.core.RuleId;
import java.util.List;

public interface RuleProvider {

    RuleDefinition get(RuleId id);

    List<RuleDefinition> all();

    /** The rules as stored now, for the admin screen; a provider that caches its rules reloads them first. */
    default List<RuleDefinition> latest() {
        return all();
    }
}
