package com.sentinel.sentinel.detection;

import com.sentinel.sentinel.enrich.entity.StoredEvent;
import com.sentinel.sentinel.ingest.message.LoginEvent;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class DetectionServiceTest {

    @Test
    void evaluatesEveryRuleAndReturnsAllMatches() {
        StoredEvent event = StoredEvent.fromLogin(
                UUID.randomUUID(),
                "acme",
                new LoginEvent("LOGIN", "alice", "203.0.113.7", true, Instant.parse("2026-06-01T10:00:00Z")),
                false);
        DetectionRule bruteForceRule = mock(DetectionRule.class);
        DetectionRule portScanRule = mock(DetectionRule.class);
        RuleMatch match = new RuleMatch(
                "acme",
                RuleMatch.Rule.BRUTE_FORCE,
                "alice|203.0.113.7",
                "203.0.113.7",
                event.getEventTime(),
                event.getEventTime(),
                List.of(UUID.randomUUID()),
                false);
        when(bruteForceRule.evaluate(event)).thenReturn(List.of(match));
        when(portScanRule.evaluate(event)).thenReturn(List.of());
        DetectionService service = new DetectionService(List.of(bruteForceRule, portScanRule));

        assertEquals(List.of(match), service.evaluate(event));
        verify(bruteForceRule).evaluate(event);
        verify(portScanRule).evaluate(event);
    }
}
