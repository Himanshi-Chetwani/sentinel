package com.sentinel.sentinel.enrich.repository;

import com.sentinel.sentinel.enrich.entity.StoredEvent;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;

public interface EventRepository extends JpaRepository<StoredEvent, UUID> {
    // Inserts a StoredEvent into the database if it does not already exist, based on the event's unique ID.
    // The method uses a native SQL query with an "ON CONFLICT DO NOTHING" clause to ensure that if an event with the same ID already exists, the insert operation is skipped.
    // The method returns the number of rows affected by the insert operation, which will be 1 if the event was successfully inserted, or 0 if the event already existed in the database. This allows the caller to determine whether the event was newly added or if it was a duplicate.
    // The @Modifying annotation indicates that the query modifies the database, and the @Transactional annotation ensures that the operation is executed within a transaction context.
    // The @Param annotation is used to bind the method parameter to the named parameter in the query.
    // This method is useful for deduplicating events in a high-throughput environment where multiple consumers may receive the same event message from Kafka, ensuring that each unique event is only stored once in the database.
    @Modifying
    @Transactional
    @Query(value = """
            INSERT INTO events (
                id, customer_id, type, event_time, source_ip, known_bad_ip,
                username, success, destination_ip, destination_port, action
            )
            VALUES (
                :#{#event.id}, :#{#event.customerId}, :#{#event.type}, :#{#event.eventTime},
                :#{#event.sourceIp}, :#{#event.knownBadIp}, :#{#event.user}, :#{#event.success},
                :#{#event.destinationIp}, :#{#event.destinationPort}, :#{#event.action}
            )
            ON CONFLICT (id) DO NOTHING
            """, nativeQuery = true)
    int insertIfAbsent(@Param("event") StoredEvent event);
}
