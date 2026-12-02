package com.sentinel.sentinel.ingest.message;

import java.util.UUID;
// The EventMessage record represents a message containing an event, including its unique identifier, the customer ID associated with the event, and the event payload itself.
// It is used for ingesting events into the system.
public record EventMessage(UUID eventId, String customerId, EventPayload event) {
}
