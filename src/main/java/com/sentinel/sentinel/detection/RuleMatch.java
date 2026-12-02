package com.sentinel.sentinel.detection;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
// rule match class is used to represent a match of a detection rule against a stored event.
// It contains information about the customer, the rule that was matched, a deduplication key, the source IP address, the first and last time the event was seen, a list of event IDs that matched the rule, and whether the source IP is known to be bad.
// The Rule enum defines the types of detection rules that can be matched, currently including BRUTE_FORCE and PORT_SCAN.
public record RuleMatch(
        String customerId,
        Rule rule,
        String dedupKey,
        String sourceIp,
        Instant firstSeen,
        Instant lastSeen,
        List<UUID> eventIds,
        boolean knownBadIp) {
    // The constructor ensures that the list of event IDs is immutable by creating a copy of the provided list.
    // This prevents external modification of the list after the RuleMatch object has been created, ensuring data integrity and thread safety.
    // List.copyOf creates a new reference to the list, which is unmodifiable and cannot be changed after creation.
    // Even if the previous list is modified, the RuleMatch object will still hold the original list of event IDs that were present at the time of its creation.
    public RuleMatch {
        eventIds = List.copyOf(eventIds);
    }

    public enum Rule {
        BRUTE_FORCE,
        PORT_SCAN
    }
}
