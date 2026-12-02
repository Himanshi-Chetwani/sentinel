package com.sentinel.sentinel.detection;

import com.sentinel.sentinel.enrich.entity.StoredEvent;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
public class DetectionService {

    private final List<DetectionRule> rules;
    // detection service is instantiated in the Spring context and is responsible for evaluating stored events against a list of detection rules.
    // It takes a list of DetectionRule implementations as a constructor argument, which are copied into an immutable list for thread safety.
    // The evaluate method iterates over each rule, applying it to the given StoredEvent and collecting any RuleMatch results into a single list, which is then returned to the caller.
    // Event consumers can use this service to determine if a stored event matches any of the configured detection rules, enabling the identification of potential security threats based on the defined criteria.
    public DetectionService(List<DetectionRule> rules) {
        this.rules = List.copyOf(rules);
    }

    // The evaluate method takes a StoredEvent as input and applies each detection rule to it, returning a list of RuleMatch objects that represent any matches found.
    public List<RuleMatch> evaluate(StoredEvent event) {
        return rules.stream()
                .flatMap(rule -> rule.evaluate(event).stream())
                .toList();
    }
}
