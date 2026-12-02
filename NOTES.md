# Notes

Kafka delivery and persistence remain at-least-once, but each accepted event receives a UUID at
ingest and that ID travels in the Kafka message. Postgres uses the event ID as its primary key and
inserts with `ON CONFLICT DO NOTHING`; only the first successful insert proceeds to detection.
Redelivered messages keep one row and are skipped by the rules. A new HTTP submission receives a
new ID, so this deduplicates Kafka redelivery, not repeated client submissions. A crash after the
insert but before rule evaluation can still leave that event out of the in-memory rule state;
durable detection replay remains future work.

The consumer relies on Spring Kafka's default retry and recovery behavior. If a database failure
continues after retries are exhausted, the record may be recovered and skipped rather than stored.
For production, configure a dead-letter topic so failed records can be inspected and replayed.

Bad IP lookup uses exact text matching. IPv6 addresses can have multiple equivalent textual
representations, so an address written differently from the value in `bad-ips.json` will not
match. The current IPv4 validator rejects non-canonical dotted-decimal forms such as leading-zero
octets, so this representation issue applies to IPv6.

Detection windows are held in memory and are lost when the application restarts. Each rule prunes
only the key being touched, using that key's newest event time; an event from one customer cannot
evict another customer's in-progress window, even if its timestamp is far in the future. Untouched
expired keys remain in memory because no maximum key count is configured. Events are processed in
arrival order while windows use event timestamps, so out-of-order events can affect detection
results.

Event timestamps outside the configured `sentinel.ingest.timestamp.max-past-age` (30 days) or
`max-future-skew` (5 minutes) are quarantined. These bounds prevent implausible timestamps from
distorting detection windows.
