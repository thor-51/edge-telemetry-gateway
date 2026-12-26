# Telemetry delivery verification

Use this checklist when confirming that telemetry reaches its destination.

1. Send one known test event and record its time and identifier.
2. Confirm that the event appears once at the destination.
3. Disconnect the destination briefly and check how queued events behave.
4. Reconnect and confirm that queued events are delivered or reported as dropped.
5. Compare sent, delivered and dropped counts before closing the test.

Record the gateway version and destination type with any delivery problem.
