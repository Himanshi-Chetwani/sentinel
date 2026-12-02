# Notes

Kafka consumption and database persistence are at-least-once, not exactly-once. If the event is
saved to Postgres but Kafka does not commit its offset before a failure, Kafka may deliver it
again and the current consumer can insert a duplicate row. The event table does not yet deduplicate
messages.

The consumer relies on Spring Kafka's default retry and recovery behavior. If a database failure
continues after retries are exhausted, the record may be recovered and skipped rather than stored.
For production, configure a dead-letter topic so failed records can be inspected and replayed.

Bad IP lookup uses exact text matching. IPv6 addresses can have multiple equivalent textual
representations, so an address written differently from the value in `bad-ips.json` will not
match. The current IPv4 validator rejects non-canonical dotted-decimal forms such as leading-zero
octets, so this representation issue applies to IPv6.

Detection windows are held in memory and are lost when the application restarts. Rules prune keys
whose newest event is outside the configured window as events are processed; no maximum key count
is configured, so many active keys can still consume memory. Events are processed in arrival order
while windows use event timestamps, so out-of-order events can affect detection results.
