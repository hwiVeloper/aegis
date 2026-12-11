package kr.co.hectofinancial.common.detection.rule;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.core.RuleId;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

public class PropertiesRuleProvider implements RuleProvider {

    private final Map<RuleId, RuleDefinition> definitions = new EnumMap<>(RuleId.class);

    public PropertiesRuleProvider(DetectionProperties props) {
        props.getRules().forEach((id, seed) -> definitions.put(id, new RuleDefinition(id, seed.isEnabled(),
                seed.getMode(), seed.getThreshold(), seed.getWindowSeconds(), seed.getParams())));
    }

    @Override
    public RuleDefinition get(RuleId id) {
        return definitions.get(id);
    }

    @Override
    public List<RuleDefinition> all() {
        return List.copyOf(definitions.values());
    }
}
