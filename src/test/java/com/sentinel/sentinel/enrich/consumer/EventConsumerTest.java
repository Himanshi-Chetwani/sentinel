package com.sentinel.sentinel.enrich.consumer;

import com.sentinel.sentinel.config.KafkaTopicConfig;
import com.sentinel.sentinel.detection.DetectionService;
import com.sentinel.sentinel.enrich.entity.StoredEvent;
import com.sentinel.sentinel.enrich.lookup.BadIpList;
import com.sentinel.sentinel.enrich.repository.EventRepository;
import com.sentinel.sentinel.ingest.service.EventTimestampProperties;
import com.sentinel.sentinel.ingest.service.EventValidator;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.kafka.core.KafkaTemplate;
import tools.jackson.databind.json.JsonMapper;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.doThrow;

class EventConsumerTest {
    private static final String EVENT_ID = "78c6287e-d5ec-4d3e-860f-d6a2b3c2380a";

    @Test
    void enrichesAndPersistsValidatedEvent() {
        var objectMapper = JsonMapper.builder().build();
        var eventRepository = mock(EventRepository.class);
        var badIpList = mock(BadIpList.class);
        var kafkaTemplate = mock(KafkaTemplate.class);
        var detectionService = mock(DetectionService.class);
        when(eventRepository.insertIfAbsent(org.mockito.ArgumentMatchers.any())).thenReturn(1);
        when(badIpList.contains("203.0.113.7")).thenReturn(true);
        var consumer = new EventConsumer(
                objectMapper, newValidator(), badIpList, eventRepository, kafkaTemplate, detectionService);

        consumer.consume("""
                {"eventId":"%s","customerId":"acme","event":{"type":"LOGIN","user":"alice",
                 "sourceIp":"203.0.113.7","success":true,"timestamp":"2026-11-23T09:00:00Z"}}
                """.formatted(EVENT_ID));

        var storedEventCaptor = ArgumentCaptor.forClass(StoredEvent.class);
        var processingOrder = inOrder(eventRepository, detectionService);
        processingOrder.verify(eventRepository).insertIfAbsent(storedEventCaptor.capture());
        StoredEvent storedEvent = storedEventCaptor.getValue();
        assertEquals(EVENT_ID, storedEvent.getId().toString());
        assertEquals("acme", storedEvent.getCustomerId());
        assertEquals("LOGIN", storedEvent.getType());
        assertEquals("alice", storedEvent.getUser());
        assertTrue(storedEvent.isKnownBadIp());
        processingOrder.verify(detectionService).evaluate(storedEvent);
        verifyNoInteractions(kafkaTemplate);
    }

    @Test
    void persistsFirewallEventFields() {
        var objectMapper = JsonMapper.builder().build();
        var eventRepository = mock(EventRepository.class);
        var badIpList = mock(BadIpList.class);
        var kafkaTemplate = mock(KafkaTemplate.class);
        var detectionService = mock(DetectionService.class);
        when(eventRepository.insertIfAbsent(org.mockito.ArgumentMatchers.any())).thenReturn(1);
        var consumer = new EventConsumer(
                objectMapper, newValidator(), badIpList, eventRepository, kafkaTemplate, detectionService);

        consumer.consume("""
                {"eventId":"%s","customerId":"acme","event":{"type":"FIREWALL","sourceIp":"192.0.2.21",
                 "destinationIp":"10.0.0.10","destinationPort":443,"action":"ALLOW",
                 "timestamp":"2026-11-23T09:04:00Z"}}
                """.formatted(EVENT_ID));

        var storedEventCaptor = ArgumentCaptor.forClass(StoredEvent.class);
        verify(eventRepository).insertIfAbsent(storedEventCaptor.capture());
        StoredEvent storedEvent = storedEventCaptor.getValue();
        assertEquals("FIREWALL", storedEvent.getType());
        assertFalse(storedEvent.isKnownBadIp());
        assertEquals("10.0.0.10", storedEvent.getDestinationIp());
        assertEquals(443, storedEvent.getDestinationPort());
        assertEquals("ALLOW", storedEvent.getAction());
    }

    @Test
    void quarantinesMalformedMessageWithRawMessageAndReason() throws Exception {
        var objectMapper = JsonMapper.builder().build();
        var eventRepository = mock(EventRepository.class);
        var badIpList = mock(BadIpList.class);
        KafkaTemplate<Object, Object> kafkaTemplate = mock(KafkaTemplate.class);
        var detectionService = mock(DetectionService.class);
        doReturn(CompletableFuture.completedFuture(null))
                .when(kafkaTemplate).send(eq(KafkaTopicConfig.EVENTS_QUARANTINE), eq(null), anyString());
        var consumer = new EventConsumer(
                objectMapper, newValidator(), badIpList, eventRepository, kafkaTemplate, detectionService);
        String rawMessage = "{not-json}";

        consumer.consume(rawMessage);

        var messageCaptor = ArgumentCaptor.forClass(String.class);
        verify(kafkaTemplate).send(eq(KafkaTopicConfig.EVENTS_QUARANTINE), eq(null), messageCaptor.capture());
        var quarantine = objectMapper.readTree(messageCaptor.getValue());
        assertEquals(rawMessage, quarantine.get("rawMessage").stringValue());
        assertEquals("Unreadable message on events topic", quarantine.get("reason").stringValue());
        verifyNoInteractions(eventRepository, badIpList);
    }

    @Test
    void quarantinesMissingCustomerIdWithoutSaving() throws Exception {
        var objectMapper = JsonMapper.builder().build();
        var eventRepository = mock(EventRepository.class);
        var badIpList = mock(BadIpList.class);
        KafkaTemplate<Object, Object> kafkaTemplate = mock(KafkaTemplate.class);
        var detectionService = mock(DetectionService.class);
        doReturn(CompletableFuture.completedFuture(null))
                .when(kafkaTemplate).send(eq(KafkaTopicConfig.EVENTS_QUARANTINE), eq(null), anyString());
        var consumer = new EventConsumer(
                objectMapper, newValidator(), badIpList, eventRepository, kafkaTemplate, detectionService);
        String rawMessage = """
                {"event":{"type":"LOGIN","user":"alice","sourceIp":"192.0.2.21",
                 "success":true,"timestamp":"2026-11-23T09:00:00Z"}}
                """;

        consumer.consume(rawMessage);

        var messageCaptor = ArgumentCaptor.forClass(String.class);
        verify(kafkaTemplate).send(eq(KafkaTopicConfig.EVENTS_QUARANTINE), eq(null), messageCaptor.capture());
        var quarantine = objectMapper.readTree(messageCaptor.getValue());
        assertEquals(rawMessage, quarantine.get("rawMessage").stringValue());
        assertTrue(quarantine.get("reason").stringValue().contains("customerId"));
        verifyNoInteractions(eventRepository, badIpList);
    }

    @Test
    void quarantinesInvalidEventIdWithoutSaving() throws Exception {
        var objectMapper = JsonMapper.builder().build();
        var eventRepository = mock(EventRepository.class);
        var badIpList = mock(BadIpList.class);
        KafkaTemplate<Object, Object> kafkaTemplate = mock(KafkaTemplate.class);
        var detectionService = mock(DetectionService.class);
        doReturn(CompletableFuture.completedFuture(null))
                .when(kafkaTemplate).send(eq(KafkaTopicConfig.EVENTS_QUARANTINE), eq("acme"), anyString());
        var consumer = new EventConsumer(
                objectMapper, newValidator(), badIpList, eventRepository, kafkaTemplate, detectionService);

        consumer.consume("""
                {"eventId":"not-a-uuid","customerId":"acme","event":{"type":"LOGIN","user":"alice",
                 "sourceIp":"192.0.2.21","success":true,"timestamp":"2026-11-23T09:00:00Z"}}
                """);

        verifyNoInteractions(eventRepository, badIpList, detectionService);
    }

    @Test
    void databaseFailurePropagatesForKafkaRetry() {
        var objectMapper = JsonMapper.builder().build();
        var eventRepository = mock(EventRepository.class);
        var badIpList = mock(BadIpList.class);
        var kafkaTemplate = mock(KafkaTemplate.class);
        var detectionService = mock(DetectionService.class);
        var databaseFailure = new IllegalStateException("database unavailable");
        doThrow(databaseFailure).when(eventRepository).insertIfAbsent(org.mockito.ArgumentMatchers.any());
        var consumer = new EventConsumer(
                objectMapper, newValidator(), badIpList, eventRepository, kafkaTemplate, detectionService);

        var thrown = org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class, () ->
                consumer.consume("""
                        {"eventId":"%s","customerId":"acme","event":{"type":"LOGIN","user":"alice",
                         "sourceIp":"192.0.2.21","success":true,"timestamp":"2026-11-23T09:00:00Z"}}
                        """.formatted(EVENT_ID)));

        assertEquals(databaseFailure, thrown);
    }

    @Test
    void redeliveredMessageIsNotEvaluatedTwice() {
        var objectMapper = JsonMapper.builder().build();
        var eventRepository = mock(EventRepository.class);
        var badIpList = mock(BadIpList.class);
        var kafkaTemplate = mock(KafkaTemplate.class);
        var detectionService = mock(DetectionService.class);
        when(eventRepository.insertIfAbsent(org.mockito.ArgumentMatchers.any())).thenReturn(1, 0);
        var consumer = new EventConsumer(
                objectMapper, newValidator(), badIpList, eventRepository, kafkaTemplate, detectionService);
        String message = """
                {"eventId":"%s","customerId":"acme","event":{"type":"LOGIN","user":"alice",
                 "sourceIp":"192.0.2.21","success":false,"timestamp":"2026-11-23T09:00:00Z"}}
                """.formatted(EVENT_ID);

        consumer.consume(message);
        consumer.consume(message);

        verify(eventRepository, times(2)).insertIfAbsent(org.mockito.ArgumentMatchers.any());
        verify(detectionService, times(1)).evaluate(org.mockito.ArgumentMatchers.any());
    }
    //
    private static EventValidator newValidator() {
        return new EventValidator(
                new EventTimestampProperties(Duration.ofDays(30), Duration.ofMinutes(5)),
                Clock.fixed(Instant.parse("2026-11-24T00:00:00Z"), ZoneOffset.UTC));
    }
}
