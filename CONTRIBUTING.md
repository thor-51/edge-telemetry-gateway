# Contributing to edge-telemetry-gateway

Thanks for helping improve edge-telemetry-gateway. This guide explains how to set up a local build, run the tests, and open a pull request.

## Prerequisites

- CMake 3.20 or newer (3.16 can build the project, but `ctest --test-dir` needs 3.20)
- A C++17 compiler, such as GCC or Clang on Linux, or Apple Clang on macOS
- OpenSSL 3
- Ninja (optional, but used in the examples below)
- Mosquitto (optional; without it the MQTT tests that need a broker are skipped)

On Debian or Ubuntu you can install the build tools with:

```bash
sudo apt install build-essential cmake ninja-build libssl-dev mosquitto
```

On macOS, with the Xcode command line tools installed:

```bash
brew install cmake ninja openssl@3 mosquitto
```

## Build

Configure and build the project from the repository root:

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

## Run the tests

Run the full test suite with CTest:

```bash
ctest --test-dir build --output-on-failure
```

Please make sure the build and the test suite pass before opening a pull request. If you fix a bug, add a test that covers it where practical.

## Pull requests

1. Fork the repository and create a branch from `main` for your change.
2. Keep each pull request focused on one change. Describe what changed and why, and link any related issue.
3. Follow the style of the surrounding code. The project is written in C++17, so avoid language features that need a newer standard.
4. Update the documentation in `docs/` and the README when your change affects behaviour, configuration, or the wire protocol.
5. Open the pull request against `main` and be ready to respond to review comments.

## Reporting issues

Search the existing issues before opening a new one. A useful report includes:

- What you expected to happen and what happened instead
- Steps to reproduce the problem
- Your operating system, compiler, and OpenSSL version
- Relevant logs or configuration, with any secrets removed

Please do not include private keys, tokens, or other credentials in issues or pull requests.
