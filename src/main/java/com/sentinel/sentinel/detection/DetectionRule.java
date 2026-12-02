package com.sentinel.sentinel.detection;

import com.sentinel.sentinel.enrich.entity.StoredEvent;

import java.util.List;
// This interface defines the contract for detection rules that can be applied to stored events.
// Implementations of this interface will evaluate a given StoredEvent and return a list of RuleMatch objects representing any matches found based on the specific detection logic implemented.
public interface DetectionRule {

    List<RuleMatch> evaluate(StoredEvent event);
}
