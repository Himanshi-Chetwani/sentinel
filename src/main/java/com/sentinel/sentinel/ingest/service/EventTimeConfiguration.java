package com.sentinel.sentinel.ingest.service;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;

@Configuration(proxyBeanMethods = false)
public class EventTimeConfiguration {

    @Bean
    Clock eventClock() {
        return Clock.systemUTC();
    }
}
