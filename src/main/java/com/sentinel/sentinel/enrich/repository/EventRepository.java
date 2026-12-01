package com.sentinel.sentinel.enrich.repository;

import com.sentinel.sentinel.enrich.entity.StoredEvent;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.UUID;

public interface EventRepository extends JpaRepository<StoredEvent, UUID> {
}
