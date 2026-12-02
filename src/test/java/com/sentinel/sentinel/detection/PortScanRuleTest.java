package com.sentinel.sentinel.detection;

import com.sentinel.sentinel.enrich.entity.StoredEvent;
import com.sentinel.sentinel.ingest.message.FirewallEvent;
import com.sentinel.sentinel.ingest.message.LoginEvent;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PortScanRuleTest {

    private static final Instant BASE_TIME = Instant.parse("2026-06-01T10:00:00Z");
    private static final String CUSTOMER = "acme";
    private static final String SOURCE_IP = "203.0.113.7";
    private static final String DESTINATION_IP = "10.0.0.10";

    @Test
    void ignoresNonFirewallEvents() {
        PortScanRule rule = newRule();
        StoredEvent loginEvent = StoredEvent.fromLogin(
                UUID.randomUUID(),
                CUSTOMER,
                new LoginEvent("LOGIN", "alice", SOURCE_IP, false, BASE_TIME),
                false);

        assertTrue(rule.evaluate(loginEvent).isEmpty());
    }

    @Test
    void repeatedHitsOnSamePortDoNotReachDistinctPortThreshold() {
        PortScanRule rule = newRule();

        assertTrue(rule.evaluate(firewall(443, BASE_TIME, "ALLOW", false)).isEmpty());
        assertTrue(rule.evaluate(firewall(443, BASE_TIME.plusSeconds(10), "DENY", false)).isEmpty());
        assertTrue(rule.evaluate(firewall(80, BASE_TIME.plusSeconds(20), "ALLOW", false)).isEmpty());
        assertTrue(rule.evaluate(firewall(80, BASE_TIME.plusSeconds(30), "DENY", false)).isEmpty());
    }

    @Test
    void matchesDistinctPortsAndIncludesHitsAsEvidence() {
        PortScanRule rule = newRule();
        StoredEvent firstHit = firewall(443, BASE_TIME, "ALLOW", false);
        StoredEvent repeatedHit = firewall(443, BASE_TIME.plusSeconds(10), "DENY", false);
        StoredEvent secondPortHit = firewall(80, BASE_TIME.plusSeconds(20), "ALLOW", true);
        StoredEvent thirdPortHit = firewall(22, BASE_TIME.plusSeconds(30), "DENY", false);

        rule.evaluate(firstHit);
        rule.evaluate(repeatedHit);
        rule.evaluate(secondPortHit);
        List<RuleMatch> matches = rule.evaluate(thirdPortHit);

        assertEquals(1, matches.size());
        RuleMatch match = matches.get(0);
        assertEquals(CUSTOMER, match.customerId());
        assertEquals(RuleMatch.Rule.PORT_SCAN, match.rule());
        assertEquals(SOURCE_IP + "|" + DESTINATION_IP, match.dedupKey());
        assertEquals(SOURCE_IP, match.sourceIp());
        assertEquals(BASE_TIME, match.firstSeen());
        assertEquals(BASE_TIME.plusSeconds(30), match.lastSeen());
        assertEquals(List.of(
                firstHit.getId(),
                repeatedHit.getId(),
                secondPortHit.getId(),
                thirdPortHit.getId()), match.eventIds());
        assertTrue(match.knownBadIp());
    }

    @Test
    void dropsHitsOutsideWindowAndKeepsHitAtWindowBoundary() {
        PortScanRule rule = newRule();
        StoredEvent expiredHit = firewall(20, BASE_TIME, "ALLOW", false);
        StoredEvent boundaryHit = firewall(21, BASE_TIME.plusSeconds(1), "ALLOW", false);
        StoredEvent recentHit = firewall(22, BASE_TIME.plusSeconds(120), "DENY", false);
        StoredEvent newestHit = firewall(23, BASE_TIME.plusSeconds(121), "ALLOW", false);

        rule.evaluate(expiredHit);
        rule.evaluate(boundaryHit);
        rule.evaluate(recentHit);
        List<RuleMatch> matches = rule.evaluate(newestHit);

        assertEquals(1, matches.size());
        assertEquals(List.of(boundaryHit.getId(), recentHit.getId(), newestHit.getId()),
                matches.get(0).eventIds());
        assertEquals(BASE_TIME.plusSeconds(1), matches.get(0).firstSeen());
        assertEquals(BASE_TIME.plusSeconds(121), matches.get(0).lastSeen());
    }

    @Test
    void keepsStateIsolatedByCustomerSourceAndDestination() {
        PortScanRule rule = newRule();
        List<StoredEvent> targetHits = new ArrayList<>();
        for (int port : List.of(80, 443)) {
            StoredEvent hit = firewall(port, BASE_TIME, CUSTOMER, SOURCE_IP, DESTINATION_IP, false);
            targetHits.add(hit);
            assertTrue(rule.evaluate(hit).isEmpty());
        }

        assertTrue(rule.evaluate(firewall(22, BASE_TIME, "globex", SOURCE_IP, DESTINATION_IP, false)).isEmpty());
        assertTrue(rule.evaluate(firewall(22, BASE_TIME, CUSTOMER, "192.0.2.9", DESTINATION_IP, false)).isEmpty());
        assertTrue(rule.evaluate(firewall(22, BASE_TIME, CUSTOMER, SOURCE_IP, "10.0.0.11", false)).isEmpty());

        StoredEvent thirdTargetHit = firewall(22, BASE_TIME, CUSTOMER, SOURCE_IP, DESTINATION_IP, false);
        List<RuleMatch> matches = rule.evaluate(thirdTargetHit);

        assertEquals(1, matches.size());
        assertEquals(List.of(
                targetHits.get(0).getId(),
                targetHits.get(1).getId(),
                thirdTargetHit.getId()), matches.get(0).eventIds());
    }

    @Test
    void futureEventFromAnotherCustomerDoesNotEvictPortHits() {
        PortScanRule rule = newRule();
        StoredEvent firstHit = firewall(80, BASE_TIME, CUSTOMER, SOURCE_IP, DESTINATION_IP, false);
        StoredEvent secondHit = firewall(443, BASE_TIME.plusSeconds(1), CUSTOMER, SOURCE_IP, DESTINATION_IP, false);

        assertTrue(rule.evaluate(firstHit).isEmpty());
        assertTrue(rule.evaluate(secondHit).isEmpty());
        assertTrue(rule.evaluate(firewall(
                22, BASE_TIME.plus(Duration.ofDays(365)), "globex", SOURCE_IP, DESTINATION_IP, false)).isEmpty());

        StoredEvent thirdHit = firewall(22, BASE_TIME.plusSeconds(2), CUSTOMER, SOURCE_IP, DESTINATION_IP, false);
        List<RuleMatch> matches = rule.evaluate(thirdHit);

        assertEquals(1, matches.size());
        assertEquals(List.of(firstHit.getId(), secondHit.getId(), thirdHit.getId()), matches.get(0).eventIds());
    }

    private static PortScanRule newRule() {
        return new PortScanRule(new DetectionProperties(
                new DetectionProperties.BruteForce(10, Duration.ofMinutes(5)),
                new DetectionProperties.PortScan(3, Duration.ofMinutes(2))));
    }

    private static StoredEvent firewall(int port, Instant time, String action, boolean knownBadIp) {
        return firewall(port, time, CUSTOMER, SOURCE_IP, DESTINATION_IP, action, knownBadIp);
    }

    private static StoredEvent firewall(
            int port,
            Instant time,
            String customerId,
            String sourceIp,
            String destinationIp,
            boolean knownBadIp) {
        return firewall(port, time, customerId, sourceIp, destinationIp, "ALLOW", knownBadIp);
    }

    private static StoredEvent firewall(
            int port,
            Instant time,
            String customerId,
            String sourceIp,
            String destinationIp,
            String action,
            boolean knownBadIp) {
        return StoredEvent.fromFirewall(
                UUID.randomUUID(),
                customerId,
                new FirewallEvent("FIREWALL", sourceIp, destinationIp, port, action, time),
                knownBadIp);
    }
}
