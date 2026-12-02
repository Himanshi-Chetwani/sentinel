package com.sentinel.sentinel.enrich.consumer;

import com.sentinel.sentinel.config.KafkaTopicConfig;
import com.sentinel.sentinel.detection.DetectionService;
import com.sentinel.sentinel.detection.RuleMatch;
import com.sentinel.sentinel.enrich.entity.StoredEvent;
import com.sentinel.sentinel.enrich.lookup.BadIpList;
import com.sentinel.sentinel.enrich.repository.EventRepository;
import com.sentinel.sentinel.ingest.message.EventPayload;
import com.sentinel.sentinel.ingest.message.FirewallEvent;
import com.sentinel.sentinel.ingest.message.LoginEvent;
import com.sentinel.sentinel.ingest.service.EventValidationException;
import com.sentinel.sentinel.ingest.service.EventValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.util.UUID;

@Component
public class EventConsumer {

    private static final Logger logger = LoggerFactory.getLogger(EventConsumer.class);

    private final ObjectMapper objectMapper;
    private final EventValidator eventValidator;
    private final BadIpList badIpList;
    private final EventRepository eventRepository;
    private final KafkaTemplate<Object, Object> kafkaTemplate;
    private final DetectionService detectionService;

    public EventConsumer(
            ObjectMapper objectMapper,
            EventValidator eventValidator,
            BadIpList badIpList,
            EventRepository eventRepository,
            KafkaTemplate<Object, Object> kafkaTemplate,
            DetectionService detectionService) {
        this.objectMapper = objectMapper;
        this.eventValidator = eventValidator;
        this.badIpList = badIpList;
        this.eventRepository = eventRepository;
        this.kafkaTemplate = kafkaTemplate;
        this.detectionService = detectionService;
    }
    // Listens to the "events" Kafka topic, deserializes the message, validates the event payload.
    // Ingest service publishes valid events to the "events" topic, and this consumer processes them for storage.
    // consumes the message, validates it, and stores it in the database. If the message is invalid, it is sent to the "events-quarantine" topic.
    @KafkaListener(topics = KafkaTopicConfig.EVENTS)
    public void consume(String message) {
        JsonNode root;
        try {
            // reads the message from the Kafka topic and parses it into a JsonNode object using the ObjectMapper.
            root = objectMapper.readTree(message);
        } catch (JacksonException exception) {
            // if the message cannot be parsed, it is sent to the quarantine topic with a reason for the failure.
            quarantine(message, "Unreadable message on events topic", null);
            return;
        }
        // if the message is not a JSON object, it is sent to the quarantine topic with a reason for the failure.
        if (root == null || !root.isObject()) {
            quarantine(message, "Message must be a JSON object", null);
            return;
        }
        // if the message does not contain a "customerId" field, or if the field is not a non-empty string, it is sent to the quarantine topic with a reason for the failure.
        JsonNode customerNode = root.get("customerId");
        if (customerNode == null || !customerNode.isTextual() || customerNode.stringValue().isBlank()) {
            quarantine(message, "Field 'customerId' must be a non-empty string", null);
            return;
        }
        // gets the customerId from the message and validates the event payload. If the payload is invalid, it is sent to the quarantine topic with a reason for the failure.
        String customerId = customerNode.stringValue();

        JsonNode eventIdNode = root.get("eventId");
        if (eventIdNode == null || !eventIdNode.isTextual()) {
            quarantine(message, "Field 'eventId' must be a UUID", customerId);
            return;
        }
        UUID eventId;
        try {
            String value = eventIdNode.stringValue();
            eventId = UUID.fromString(value);
            if (!eventId.toString().equalsIgnoreCase(value)) {
                quarantine(message, "Field 'eventId' must be a UUID", customerId);
                return;
            }
        } catch (IllegalArgumentException exception) {
            quarantine(message, "Field 'eventId' must be a UUID", customerId);
            return;
        }

        EventPayload payload;
        try {
            payload = eventValidator.validate(root.get("event"));
        } catch (EventValidationException exception) {
            quarantine(message, exception.getMessage(), customerId);
            return;
        }
        // if the payload is valid, it is converted to a StoredEvent object and saved to the database. If the payload type is not supported, an exception is thrown.
        StoredEvent storedEvent;
        if (payload instanceof LoginEvent loginEvent) {
            boolean knownBad = badIpList.contains(loginEvent.sourceIp());
            storedEvent = StoredEvent.fromLogin(eventId, customerId, loginEvent, knownBad);
        } else if (payload instanceof FirewallEvent firewallEvent) {
            boolean knownBad = badIpList.contains(firewallEvent.sourceIp());
            storedEvent = StoredEvent.fromFirewall(eventId, customerId, firewallEvent, knownBad);
        } else {
            throw new IllegalStateException("Unsupported event payload type: " + payload.getClass().getName());
        }
        int inserted = eventRepository.insertIfAbsent(storedEvent);
        if (inserted == 0) {
            return;
        }
        if (inserted != 1) {
            throw new IllegalStateException("Expected one inserted event, got " + inserted);
        }
        // evaluates the stored event against the detection rules using the DetectionService.
        // If any matches are found, they are logged for further analysis.
    for (RuleMatch match : detectionService.evaluate(storedEvent)) {
        logger.info("Detection match: rule={}, customer={}, eventCount={}",
                match.rule(), match.customerId(), match.eventIds().size());
    }
    }
    // Sends a message to the "events-quarantine" Kafka topic with the raw message and the reason for the quarantine.
    private void quarantine(String rawMessage, String reason, String customerId) {
        try {
            String quarantineMessage = objectMapper.writeValueAsString(new ConsumerQuarantineMessage(rawMessage, reason));
            kafkaTemplate.send(KafkaTopicConfig.EVENTS_QUARANTINE, customerId, quarantineMessage).join();
        } catch (JacksonException exception) {
            throw new IllegalStateException("Could not serialize consumer quarantine message", exception);
        }
    }
    // record type to represent a message that is sent to the "events-quarantine" Kafka topic.
    // It contains the raw message and the reason for the quarantine.
    // It creates an immutable data structure that can be easily serialized to JSON using the ObjectMapper.
    private record ConsumerQuarantineMessage(String rawMessage, String reason) {
    }
}
