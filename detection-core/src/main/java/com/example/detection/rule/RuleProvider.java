package com.example.detection.rule;

import com.example.detection.core.RuleId;
import java.util.List;

public interface RuleProvider {

    RuleDefinition get(RuleId id);

    List<RuleDefinition> all();
}
