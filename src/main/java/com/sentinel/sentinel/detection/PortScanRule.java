package com.sentinel.sentinel.detection;

import com.sentinel.sentinel.enrich.entity.StoredEvent;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

@Component
// Port scan rule is a detection rule that identifies multiple connection attempts to different ports on the same destination IP address from the same source IP address within a specified time window.
public class PortScanRule implements DetectionRule {

    // distinctPortThreshold is the minimum number of distinct ports that must be hit within the specified time window to trigger a port scan detection.
    // window is the time duration within which the distinct port hits are counted for detection purposes.
    // hitsByKey is a map that tracks the list of PortHit objects for each unique combination of customer ID, source IP, and destination IP.
    // newestEventTimeByKey is a map that tracks the most recent event time for each unique combination of customer ID, source IP, and destination IP to determine the cutoff time for counting distinct port hits.
    private final int distinctPortThreshold;
    private final Duration window;
    private final Map<Key, List<PortHit>> hitsByKey = new HashMap<>();
    private final Map<Key, Instant> newestEventTimeByKey = new HashMap<>();

    // The constructor initializes the PortScanRule with the configuration properties for port scan detection, including the distinct port threshold and the time window.
    public PortScanRule(DetectionProperties properties) {
        this.distinctPortThreshold = properties.portScan().distinctPorts();
        this.window = properties.portScan().window();
    }

    // Stored event is an event that has been enriched with additional information, such as customer ID, source IP, destination IP, destination port, event time, and whether the source IP is known to be bad.
    // We get the stored event from the database and evaluate it against the port scan detection rule.
    // evaluate is called by the detection engine to determine if the stored event matches the port scan detection criteria.
    @Override
    public synchronized List<RuleMatch> evaluate(StoredEvent event) {
        removeExpiredKeys(event.getEventTime());
        // if it's a firewall event we check if the source ip has hit multiple ports on the same destination ip within the configured time window.
        if (!"FIREWALL".equals(event.getType())) {
            return List.of();
        }
        // We create a Key object using the customer ID, source IP, and destination IP from the event to uniquely identify the combination of these attributes for tracking port hits.
        Key key = new Key(event.getCustomerId(), event.getSourceIp(), event.getDestinationIp());
        // We update the newest event time for this key in the newestEventTimeByKey map, ensuring that we always have the most recent event time for calculating the cutoff time for counting distinct port hits.
        Instant newestEventTime = newestEventTimeByKey.merge(
                key,
                event.getEventTime(),
                (previous, current) -> current.isAfter(previous) ? current : previous);
        // We calculate the cutoff time by subtracting the configured window duration from the newest event time, which determines the time frame within which we count distinct port hits for detection purposes.
        Instant cutoff = newestEventTime.minus(window);

        // We retrieve the list of PortHit objects for this key from the hitsByKey map, creating a new list if none exists.
        // We then remove any PortHit objects that occurred before the cutoff time, ensuring that we only consider recent port hits for detection.
        List<PortHit> hits = hitsByKey.computeIfAbsent(key, ignored -> new ArrayList<>());
        hits.removeIf(hit -> hit.eventTime().isBefore(cutoff));
        if (event.getEventTime().isBefore(cutoff)) {
            if (hits.isEmpty()) {
                hitsByKey.remove(key);
                newestEventTimeByKey.remove(key);
            }
            return List.of();
        }
        // We add a new PortHit object to the list of hits for this key, representing the current event's destination port, event time, event ID, and whether the source IP is known to be bad.
        hits.add(new PortHit(
                event.getDestinationPort(),
                event.getEventTime(),
                event.getId(),
                event.isKnownBadIp()));
        // We create a set of distinct ports from the list of PortHit objects for this key, counting the number of unique destination ports that have been hit within the configured time window.
        Set<Integer> distinctPorts = new HashSet<>();
        // We iterate through the list of PortHit objects for this key, adding each destination port to the distinctPorts set to ensure that we only count unique ports.
        for (PortHit hit : hits) {
            distinctPorts.add(hit.port());
        }
        // if the number of distinct ports is less than the configured threshold, we return an empty list, indicating that no port scan detection has occurred.
        if (distinctPorts.size() < distinctPortThreshold) {
            return List.of();
        }

        // event ids is a list that will hold the UUIDs of the events that contributed to the port scan detection, firstSeen is initialized to the newest event time, and knownBadIp is initialized to false.
        List<UUID> eventIds = new ArrayList<>(hits.size());
        Instant firstSeen = newestEventTime;
        boolean knownBadIp = false;
        for (PortHit hit : hits) {
            eventIds.add(hit.eventId());
            if (hit.eventTime().isBefore(firstSeen)) {
                firstSeen = hit.eventTime();
            }
            knownBadIp |= hit.knownBadIp();
        }

        // returns a list containing a single RuleMatch object that represents the detected port scan attempt, including the customer ID, rule type, deduplication key, source IP, first and last seen times, list of event IDs, and known bad IP status.
        return List.of(new RuleMatch(
                event.getCustomerId(),
                RuleMatch.Rule.PORT_SCAN,
                event.getSourceIp() + "|" + event.getDestinationIp(),
                event.getSourceIp(),
                firstSeen,
                newestEventTime,
                eventIds,
                knownBadIp));
    }

    // removeExpiredKeys is a private method that removes any keys from the hitsByKey and newestEventTimeByKey maps whose newest event time is outside the configured time window.
    // It calculates the cutoff time by subtracting the window duration from the provided event time and
    private void removeExpiredKeys(Instant eventTime) {
        Instant cutoff = eventTime.minus(window);
        newestEventTimeByKey.entrySet().removeIf(entry -> {
            if (entry.getValue().isBefore(cutoff)) {
                hitsByKey.remove(entry.getKey());
                return true;
            }
            return false;
        });
    }

    private record Key(String customerId, String sourceIp, String destinationIp) {
    }

    private record PortHit(int port, Instant eventTime, UUID eventId, boolean knownBadIp) {
    }
}
