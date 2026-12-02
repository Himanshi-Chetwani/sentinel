package com.sentinel.sentinel;

import com.sentinel.sentinel.enrich.repository.EventRepository;
import com.sentinel.sentinel.enrich.entity.StoredEvent;
import com.sentinel.sentinel.ingest.message.LoginEvent;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Import(TestcontainersConfiguration.class)
@SpringBootTest
class SentinelApplicationTests {

	@Autowired
	private EventRepository eventRepository;

	@Test
	void contextLoads() {
	}

	@Test
	void duplicateEventIdIsInsertedOnlyOnce() {
		UUID eventId = UUID.randomUUID();
		StoredEvent event = StoredEvent.fromLogin(
				eventId,
				"acme",
				new LoginEvent("LOGIN", "alice", "192.0.2.21", false, Instant.parse("2026-11-23T09:00:00Z")),
				false);

		assertEquals(1, eventRepository.insertIfAbsent(event));
		assertEquals(0, eventRepository.insertIfAbsent(event));
		assertTrue(eventRepository.findById(eventId).isPresent());
	}

}
