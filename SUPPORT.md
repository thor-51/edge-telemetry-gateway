# Support

Start with the README and [`docs/USAGE.md`](docs/USAGE.md) for building, running, and configuring the gateway and collector. Check `CHANGELOG.md` if behaviour changed after an update.

## Reporting a problem

Search existing issues first. A useful report includes:

- the version or commit for both the gateway and collector
- the operating system, architecture, compiler, and build options
- whether you ran the binaries directly or through Docker Compose
- the relevant configuration, with certificate paths and private addresses removed
- the smallest device, message, or reconnect sequence that reproduces the problem
- gateway and collector logs around the failure, including sequence or acknowledgement details
- what delivery behaviour you expected and what happened instead

For build problems, include the CMake command and the first compiler or linker error. For connection problems, say whether mutual TLS was enabled and which side closed the connection.

Never attach private keys, certificates containing private material, device credentials, or production telemetry. Replace them with test values that keep the same structure.

## Feature requests

Open an issue describing the deployment, link conditions, and delivery or scaling behaviour you need, with any measurements that show the current limit.
