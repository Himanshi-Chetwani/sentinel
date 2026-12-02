package com.sentinel.sentinel.detection;

import com.sentinel.sentinel.enrich.entity.StoredEvent;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Component
// Brute force rule is a detection rule that identifies multiple failed login attempts from the same IP address within a specified time window.
public class BruteForceRule implements DetectionRule {
    // The BruteForceRule class implements the DetectionRule interface and provides the logic to evaluate stored events for brute force login attempts.
    // It maintains a map of failed login attempts keyed by a combination of customer ID, user, and source IP address.
    private final int failedAttemptThreshold;
    private final Duration window;
    private final Map<Key, List<FailedLogin>> failuresByKey = new HashMap<>();
    private final Map<Key, Instant> newestEventTimeByKey = new HashMap<>();

    // The brute force rule constructor takes a DetectionProperties object as a parameter, which contains the configuration for brute force detection
    public BruteForceRule(DetectionProperties properties) {
        this.failedAttemptThreshold = properties.bruteForce().failedAttempts();
        this.window = properties.bruteForce().window();
    }

    @Override
    // The evaluate method processes a given StoredEvent and determines if it matches the brute force detection criteria.
    // evaluate is called by the detection engine to determine if the stored event matches the brute force detection criteria.
    public synchronized List<RuleMatch> evaluate(StoredEvent event) {
        removeExpiredKeys(event.getEventTime());
        // First, it checks if the event type is "LOGIN".
        // If not, it returns an empty list, indicating no matches.
        if (!"LOGIN".equals(event.getType())) {
            return List.of();
        }
        // It constructs a Key object using the customer ID, user, and source IP from the event.
        // It checks if there are any existing failed login attempts for this key in the failuresByKey map.
        // if none it creates a new list to track failed attempts if the current event is a failed login.
        // if the failed login attempts exist, it removes any that are outside the specified time window.
        Key key = new Key(event.getCustomerId(), event.getUser(), event.getSourceIp());
        List<FailedLogin> failures = failuresByKey.get(key);
        if (failures == null) {
            if (Boolean.FALSE.equals(event.getSuccess())) {
                failures = new ArrayList<>();
                failuresByKey.put(key, failures);
            } else {
                return List.of();
            }
        }
        Instant newestEventTime = newestEventTimeByKey.merge(
                key,
                event.getEventTime(),
                (previous, current) -> current.isAfter(previous) ? current : previous);
        // It calculates a cutoff time using the newest event time observed for this key.
        Instant cutoff = newestEventTime.minus(window);
        // It removes any failed login attempts from the list that occurred before the cutoff time, ensuring that only recent failures are considered for detection.
        failures.removeIf(failure -> failure.eventTime().isBefore(cutoff));
        // If the current event is a failed login attempt, it adds it to the list of failures and returns an empty list, indicating no matches yet.
        if (Boolean.FALSE.equals(event.getSuccess())) {
            if (!event.getEventTime().isBefore(cutoff)) {
                failures.add(new FailedLogin(event.getEventTime(), event.getId(), event.isKnownBadIp()));
            } else {
                removeKeyIfEmpty(key, failures);
            }
            return List.of();
        }
        // If the current event is a successful login, it checks if there are enough recent failed attempts to trigger a brute force detection.
        if (!Boolean.TRUE.equals(event.getSuccess())) {
            return List.of();
        }
        // It filters the list of failures to include only those that occurred before or at the same time as the current event.
        // Counts the attempts and if the count is less than the configured threshold, it returns an empty list, indicating no matches.
        List<FailedLogin> eligibleFailures = failures.stream()
                .filter(failure -> !failure.eventTime().isAfter(event.getEventTime()))
                .toList();
        if (eligibleFailures.size() < failedAttemptThreshold) {
            removeKeyIfEmpty(key, failures);
            return List.of();
        }
        // Eligible features now contains all the failed login attempts that occurred before or at the same time as the current successful login event.
        // It creates a list of event IDs from the eligible failures
        // It also determines the first seen time and whether any of the source IPs are known to be bad.
        // It checks if the source IP is known to be bad and updates the knownBadIp flag accordingly.
        // Among the eligible failures, it finds the earliest event time to set as the first seen time for the RuleMatch.
        List<UUID> eventIds = new ArrayList<>(eligibleFailures.size() + 1);
        Instant firstSeen = event.getEventTime();
        boolean knownBadIp = event.isKnownBadIp();
        for (FailedLogin failure : eligibleFailures) {
            eventIds.add(failure.eventId());
            if (failure.eventTime().isBefore(firstSeen)) {
                firstSeen = failure.eventTime();
            }
            knownBadIp |= failure.knownBadIp();
        }
        eventIds.add(event.getId());

        failures.clear();
        failuresByKey.remove(key);
        newestEventTimeByKey.remove(key);
        // returns a list containing a single RuleMatch object that represents the detected brute force login attempt, including the customer ID, rule type, deduplication key, source IP, first and last seen times, list of event IDs, and known bad IP status.
        return List.of(new RuleMatch(
                event.getCustomerId(),
                RuleMatch.Rule.BRUTE_FORCE,
                event.getUser() + "|" + event.getSourceIp(),
                event.getSourceIp(),
                firstSeen,
                event.getEventTime(),
                eventIds,
                knownBadIp));
    }
    // removeExpiredKeys is a private method that removes any keys from the failuresByKey and newestEventTimeByKey maps whose newest event time is outside the configured time window.
    private void removeExpiredKeys(Instant eventTime) {
        Instant cutoff = eventTime.minus(window);
        newestEventTimeByKey.entrySet().removeIf(entry -> {
            if (entry.getValue().isBefore(cutoff)) {
                failuresByKey.remove(entry.getKey());
                return true;
            }
            return false;
        });
    }

    // removeKeyIfEmpty is a private method that removes a key from the failuresByKey and newestEventTimeByKey maps if the list of failures for that key is empty.
    // This is used to clean up the state when there are no more failed login attempts for
    private void removeKeyIfEmpty(Key key, List<FailedLogin> failures) {
        if (failures.isEmpty()) {
            failuresByKey.remove(key);
            newestEventTimeByKey.remove(key);
        }
    }

    private record Key(String customerId, String user, String sourceIp) {
    }

    private record FailedLogin(Instant eventTime, UUID eventId, boolean knownBadIp) {
    }
}
