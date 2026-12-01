package com.sentinel.sentinel.enrich.lookup;

import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.Set;

@Component
public class BadIpList {

    private final Set<String> badIps;
    // Loads a list of known bad IP addresses from a JSON file located in the classpath.
    // The JSON file is expected to contain an array of strings, each representing a bad IP address.
    // The list is loaded into a Set for efficient lookup.
    public BadIpList(ObjectMapper objectMapper) {
        try (var input = new ClassPathResource("bad-ips.json").getInputStream()) {
            this.badIps = Set.copyOf(objectMapper.readValue(input, new TypeReference<Set<String>>() {}));
        } catch (IOException | JacksonException exception) {
            throw new IllegalStateException("Failed to load bad IP list from classpath: bad-ips.json", exception);
        }
    }
    // Checks if a given IP address is in the list of known bad IP addresses.
    public boolean contains(String ip) {
        return ip != null && badIps.contains(ip);
    }
}
