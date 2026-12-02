package com.sentinel.sentinel.enrich.entity;

import com.sentinel.sentinel.ingest.message.FirewallEvent;
import com.sentinel.sentinel.ingest.message.LoginEvent;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

@Entity
@Table(name = "events")
// Factory design pattern is a creational design pattern that provides an interface for creating objects in a superclass, but allows subclasses to alter the type of objects that will be created.
// In this case, the StoredEvent class has two static factory methods (fromLogin and fromFirewall) that create instances of StoredEvent based on the type of event being processed.
// This allows for a clean separation of concerns and makes it easy to add new event types in the future without modifying the existing code.
public class StoredEvent {

    @Id
    @Column(name = "id", nullable = false)
    private UUID id;

    @Column(name = "customer_id", nullable = false, length = 64)
    private String customerId;

    @Column(name = "type", nullable = false, length = 16)
    private String type;

    @Column(name = "event_time", nullable = false)
    private Instant eventTime;

    @Column(name = "source_ip", nullable = false, length = 45)
    private String sourceIp;

    @Column(name = "known_bad_ip", nullable = false)
    private boolean knownBadIp;

    @Column(name = "username", length = 256)
    private String user;

    @Column(name = "success")
    private Boolean success;

    @Column(name = "destination_ip", length = 45)
    private String destinationIp;

    @Column(name = "destination_port")
    private Integer destinationPort;

    @Column(name = "action", length = 5)
    private String action;

    @Column(name = "stored_at", insertable = false, updatable = false)
    private Instant storedAt;

    protected StoredEvent() {
    }
    // StoredEvent is a private constructor that initializes the fields of the StoredEvent class with the provided values.
    // It uses Objects.requireNonNull to ensure that the id field is not null, throwing a NullPointerException if it is.

    private StoredEvent(
            UUID id,
            String customerId,
            String type,
            Instant eventTime,
            String sourceIp,
            boolean knownBadIp,
            String user,
            Boolean success,
            String destinationIp,
            Integer destinationPort,
            String action) {
        this.id = Objects.requireNonNull(id);
        this.customerId = customerId;
        this.type = type;
        this.eventTime = eventTime;
        this.sourceIp = sourceIp;
        this.knownBadIp = knownBadIp;
        this.user = user;
        this.success = success;
        this.destinationIp = destinationIp;
        this.destinationPort = destinationPort;
        this.action = action;
    }
    // The fromLogin static factory method creates a new StoredEvent instance from a LoginEvent, mapping the relevant fields and setting the type to "LOGIN".
    // It is static because it does not require an instance of StoredEvent to be called, and it returns a new instance of StoredEvent based on the provided parameters.
    // The fromFirewall static factory method creates a new StoredEvent instance from a FirewallEvent, mapping the relevant fields and setting the type to "FIREWALL". It is also static for
    // A unique identifier (UUID) is generated for each event to ensure that each event can be uniquely identified and tracked throughout the system. This is important for deduplication, correlation, and auditing purposes. It is static so that it can be called without an instance of StoredEvent, and it returns a new instance of StoredEvent based on the provided parameters.
    public static StoredEvent fromLogin(UUID id, String customerId, LoginEvent event, boolean knownBad) {
        return new StoredEvent(
                id,
                customerId,
                "LOGIN",
                event.timestamp(),
                event.sourceIp(),
                knownBad,
                event.user(),
                event.success(),
                null,
                null,
                null);
    }
    // The fromFirewall static factory method creates a new StoredEvent instance from a FirewallEvent, mapping the relevant fields and setting the type to "FIREWALL". It is also static for the same reasons as fromLogin.
    public static StoredEvent fromFirewall(UUID id, String customerId, FirewallEvent event, boolean knownBad) {
        return new StoredEvent(
                id,
                customerId,
                "FIREWALL",
                event.timestamp(),
                event.sourceIp(),
                knownBad,
                null,
                null,
                event.destinationIp(),
                event.destinationPort(),
                event.action());
    }

    public UUID getId() {
        return id;
    }

    public String getCustomerId() {
        return customerId;
    }

    public String getType() {
        return type;
    }

    public Instant getEventTime() {
        return eventTime;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public boolean isKnownBadIp() {
        return knownBadIp;
    }

    public String getUser() {
        return user;
    }

    public Boolean getSuccess() {
        return success;
    }

    public String getDestinationIp() {
        return destinationIp;
    }

    public Integer getDestinationPort() {
        return destinationPort;
    }

    public String getAction() {
        return action;
    }

    public Instant getStoredAt() {
        return storedAt;
    }
}
