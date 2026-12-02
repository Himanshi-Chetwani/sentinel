package com.sentinel.sentinel.ingest.service;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;
// The EventTimestampProperties record holds configuration properties related to event timestamp validation, specifically the maximum allowed age of past events and the maximum allowed skew for future events.
// It is annotated with @ConfigurationProperties to bind properties from the application's configuration files (e.g., application.yaml) and @Validated to enable validation of the properties.
@Validated
@ConfigurationProperties(prefix = "sentinel.ingest.timestamp")
public record EventTimestampProperties(
        @NotNull Duration maxPastAge,
        @NotNull Duration maxFutureSkew) {

    @AssertTrue(message = "timestamp limits must not be negative")
    public boolean isNonNegative() {
        return (maxPastAge == null || !maxPastAge.isNegative())
                && (maxFutureSkew == null || !maxFutureSkew.isNegative());
    }
}
