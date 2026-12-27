# Frequently asked questions

## What does the gateway do?

The edge telemetry gateway and collector move telemetry from many devices over unreliable links. The design focuses on lossless delivery, mutual TLS and scaling with epoll on Linux or kqueue on supported BSD and macOS systems.

## What do I need to build it?

You need a C++17 compiler and CMake. Follow the README for the exact configure and build commands, and check `CMakeLists.txt` for optional features before enabling them.

## What if devices connect but no telemetry arrives?

Confirm the collector address and port, check that mutual TLS certificates match on both sides, and verify the device clock is close enough for certificate validation. Then check gateway and collector logs for the first rejected connection rather than the last retry.

## What if delivery stalls on a flaky link?

Note the link type, packet loss, reconnect frequency and queue depth if the logs expose it. Test with the demo setup first, then add one device at a time so you can tell a capacity problem from a single bad connection.

## How should I report a performance problem?

Include your operating system, compiler version, device count, message rate, message size, CPU and memory use, and whether TLS was enabled. The `bench` folder may help you produce a repeatable comparison.

## Can I run it in Docker?

The repository includes a `Dockerfile` and `compose.yaml`. Check which ports and certificate paths the compose file expects before using it outside a local test.

## Where do I report a bug?

Search existing issues first, then open one with build options, platform, steps to reproduce, expected behaviour and the relevant log lines with secrets removed.
