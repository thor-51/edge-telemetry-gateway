## Summary

Describe the change and link any related issue. Note whether it affects the gateway, collector, protocol, delivery guarantees, or deployment.

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Performance improvement
- [ ] Documentation
- [ ] Refactor or maintenance

## Testing

List the build, test, fuzz, benchmark, or manual checks you ran, including the operating system and compiler where relevant.

- [ ] I ran the relevant automated tests, or explained why they were not run.
- [ ] For delivery or reconnect changes, I tested loss, duplication, ordering, or backpressure behaviour where practical.
- [ ] For mutual TLS or certificate changes, I tested valid and invalid certificate cases.
- [ ] For epoll or kqueue changes, I noted the platform tested.

## Compatibility and performance

Describe any wire format, configuration, metric, or deployment changes, plus benchmark results where performance could be affected. Remove this section if it does not apply.

## Checklist

- [ ] My change is focused and does not include unrelated edits.
- [ ] I updated the documentation and changelog where behaviour changed.
- [ ] I checked that no certificates, private keys, tokens, or device data are included.
