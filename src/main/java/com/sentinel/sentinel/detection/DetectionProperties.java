package com.sentinel.sentinel.detection;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;
// Detection Properties class is used to bind the properties defined in application.yml file under sentinel.detection prefix to a Java object.
// It contains two nested records, BruteForce and PortScan, which represent the configuration for brute force and port scan detection respectively.
// Each nested record has its own validation constraints to ensure that the values provided in the configuration are valid.
// Brute force scan detects multiple failed login attempts from the same IP address within a specified time window
// while port scan detection identifies multiple connection attempts to different ports from the same IP address within a specified time window.
// min validates the number of failed attempts or distinct ports to be at least 1, and not null validates the duration window to be present in the configuration.
// duration window is used to specify the time frame in which the failed attempts or distinct ports are counted for detection purposes.
@Validated
@ConfigurationProperties(prefix = "sentinel.detection")
public record DetectionProperties(
        @Valid BruteForce bruteForce,
        @Valid PortScan portScan) {

    public record BruteForce(
            @Min(1) int failedAttempts,
            @NotNull Duration window) {
    }

    public record PortScan(
            @Min(1) int distinctPorts,
            @NotNull Duration window) {
    }
}
