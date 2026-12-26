# Telemetry data checklist

Use this checklist when you add a new telemetry field or change an existing one.

## Field design

- Give the field a stable name and document its unit, type, and valid range.
- Say whether the value is measured, derived, or reported by a device.
- Decide what happens when the value is missing, stale, or outside its valid range.
- Avoid collecting identifiers or location data unless the feature truly needs them.

## Compatibility

- Keep old field names readable where collectors may still send them.
- Note any change that affects dashboards, alerts, or stored historical data.
- Add a small sample payload to the relevant test or fixture.

## Review

Before merging, confirm that logs and error messages do not expose secrets or personal data, and update the usage or architecture notes if the data flow changed.
