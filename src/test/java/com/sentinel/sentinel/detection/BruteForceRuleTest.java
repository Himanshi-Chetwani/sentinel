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

class BruteForceRuleTest {

    private static final Instant BASE_TIME = Instant.parse("2026-06-01T10:00:00Z");
    private static final String CUSTOMER = "acme";
    private static final String USER = "alice";
    private static final String SOURCE_IP = "203.0.113.7";

    @Test
    void ignoresNonLoginEvents() {
        BruteForceRule rule = newRule();
        StoredEvent firewallEvent = StoredEvent.fromFirewall(
                UUID.randomUUID(),
                CUSTOMER,
                new FirewallEvent("FIREWALL", SOURCE_IP, "10.0.0.10", 443, "DENY", BASE_TIME),
                false);

        assertTrue(rule.evaluate(firewallEvent).isEmpty());
    }

    @Test
    void doesNotMatchUntilThresholdFailuresAreFollowedBySuccess() {
        BruteForceRule rule = newRule();
        StoredEvent firstFailure = login(false, BASE_TIME, false);
        StoredEvent secondFailure = login(false, BASE_TIME.plusSeconds(30), false);

        assertTrue(rule.evaluate(firstFailure).isEmpty());
        assertTrue(rule.evaluate(secondFailure).isEmpty());
        assertTrue(rule.evaluate(login(true, BASE_TIME.plusSeconds(31), false)).isEmpty());
    }

    @Test
    void matchesThresholdFailuresAndSuccessThenClearsFailures() {
        BruteForceRule rule = newRule();
        StoredEvent firstFailure = login(false, BASE_TIME, false);
        StoredEvent secondFailure = login(false, BASE_TIME.plusSeconds(30), false);
        StoredEvent thirdFailure = login(false, BASE_TIME.plusSeconds(60), true);
        StoredEvent success = login(true, BASE_TIME.plusSeconds(90), false);

        rule.evaluate(firstFailure);
        rule.evaluate(secondFailure);
        rule.evaluate(thirdFailure);
        List<RuleMatch> matches = rule.evaluate(success);

        assertEquals(1, matches.size());
        RuleMatch match = matches.get(0);
        assertEquals(CUSTOMER, match.customerId());
        assertEquals(RuleMatch.Rule.BRUTE_FORCE, match.rule());
        assertEquals(USER + "|" + SOURCE_IP, match.dedupKey());
        assertEquals(SOURCE_IP, match.sourceIp());
        assertEquals(BASE_TIME, match.firstSeen());
        assertEquals(BASE_TIME.plusSeconds(90), match.lastSeen());
        assertEquals(List.of(
                firstFailure.getId(),
                secondFailure.getId(),
                thirdFailure.getId(),
                success.getId()), match.eventIds());
        assertTrue(match.knownBadIp());

        assertTrue(rule.evaluate(login(true, BASE_TIME.plusSeconds(120), false)).isEmpty());
    }

    @Test
    void dropsFailuresOlderThanWindowButKeepsFailureAtWindowBoundary() {
        BruteForceRule rule = newRule();
        StoredEvent expiredFailure = login(false, BASE_TIME, false);
        StoredEvent boundaryFailure = login(false, BASE_TIME.plusSeconds(1), false);
        StoredEvent secondRecentFailure = login(false, BASE_TIME.plusSeconds(2), false);
        StoredEvent recentFailure = login(false, BASE_TIME.plusSeconds(300), false);

        rule.evaluate(expiredFailure);
        rule.evaluate(boundaryFailure);
        rule.evaluate(secondRecentFailure);
        rule.evaluate(recentFailure);

        StoredEvent success = login(true, BASE_TIME.plusSeconds(301), false);
        List<RuleMatch> matches = rule.evaluate(success);

        assertEquals(1, matches.size());
        assertEquals(List.of(
                        boundaryFailure.getId(),
                        secondRecentFailure.getId(),
                        recentFailure.getId(),
                        success.getId()),
                matches.get(0).eventIds());
        assertEquals(BASE_TIME.plusSeconds(1), matches.get(0).firstSeen());
    }

    @Test
    void keepsStateIsolatedByCustomerUserAndSourceIp() {
        BruteForceRule rule = newRule();
        List<StoredEvent> firstKeyFailures = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            StoredEvent failure = login(false, BASE_TIME.plusSeconds(i), "acme", "alice", SOURCE_IP, false);
            firstKeyFailures.add(failure);
            assertTrue(rule.evaluate(failure).isEmpty());
        }

        assertTrue(rule.evaluate(login(false, BASE_TIME.plusSeconds(2), "globex", "alice", SOURCE_IP, false)).isEmpty());
        assertTrue(rule.evaluate(login(false, BASE_TIME.plusSeconds(3), "acme", "bob", SOURCE_IP, false)).isEmpty());
        assertTrue(rule.evaluate(login(false, BASE_TIME.plusSeconds(4), "acme", "alice", "192.0.2.9", false)).isEmpty());
        assertTrue(rule.evaluate(login(true, BASE_TIME.plusSeconds(5), "acme", "alice", SOURCE_IP, false)).isEmpty());

        StoredEvent thirdFailure = login(false, BASE_TIME.plusSeconds(6), "acme", "alice", SOURCE_IP, false);
        rule.evaluate(thirdFailure);
        List<RuleMatch> matches = rule.evaluate(
                login(true, BASE_TIME.plusSeconds(7), "acme", "alice", SOURCE_IP, false));

        assertEquals(1, matches.size());
        List<UUID> matchEventIds = matches.get(0).eventIds();
        assertEquals(firstKeyFailures.get(0).getId(), matchEventIds.get(0));
        assertEquals(firstKeyFailures.get(1).getId(), matchEventIds.get(1));
        assertEquals(thirdFailure.getId(), matchEventIds.get(2));
    }

    @Test
    void futureEventFromAnotherCustomerDoesNotEvictFailures() {
        BruteForceRule rule = newRule();
        StoredEvent firstFailure = login(false, BASE_TIME, "acme", USER, SOURCE_IP, false);
        StoredEvent secondFailure = login(false, BASE_TIME.plusSeconds(1), "acme", USER, SOURCE_IP, false);

        assertTrue(rule.evaluate(firstFailure).isEmpty());
        assertTrue(rule.evaluate(secondFailure).isEmpty());
        assertTrue(rule.evaluate(login(
                false, BASE_TIME.plus(Duration.ofDays(365)), "globex", USER, SOURCE_IP, false)).isEmpty());

        StoredEvent thirdFailure = login(false, BASE_TIME.plusSeconds(2), "acme", USER, SOURCE_IP, false);
        StoredEvent success = login(true, BASE_TIME.plusSeconds(3), "acme", USER, SOURCE_IP, false);
        assertTrue(rule.evaluate(thirdFailure).isEmpty());
        List<RuleMatch> matches = rule.evaluate(success);

        assertEquals(1, matches.size());
        assertEquals(List.of(
                firstFailure.getId(), secondFailure.getId(), thirdFailure.getId(), success.getId()),
                matches.get(0).eventIds());
    }

    private static BruteForceRule newRule() {
        return new BruteForceRule(new DetectionProperties(
                new DetectionProperties.BruteForce(3, Duration.ofMinutes(5)),
                new DetectionProperties.PortScan(50, Duration.ofMinutes(2))));
    }

    private static StoredEvent login(boolean success, Instant time, boolean knownBadIp) {
        return login(success, time, CUSTOMER, USER, SOURCE_IP, knownBadIp);
    }

    private static StoredEvent login(
            boolean success,
            Instant time,
            String customerId,
            String user,
            String sourceIp,
            boolean knownBadIp) {
        return StoredEvent.fromLogin(
                UUID.randomUUID(),
                customerId,
                new LoginEvent("LOGIN", user, sourceIp, success, time),
                knownBadIp);
    }
}
