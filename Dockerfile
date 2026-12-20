# Gateway, collector and chaos proxy in one small image.
#
#   docker build -t etg .
#
# The build stage compiles with tests and benchmarks off; the runtime stage
# has only the binaries, OpenSSL's runtime library, and the openssl CLI that
# the certificate script needs. Everything runs as an unprivileged user.

FROM debian:bookworm AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake ninja-build g++ libssl-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DETG_BUILD_TESTS=OFF -DETG_BUILD_BENCH=OFF \
 && cmake --build build

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends libssl3 openssl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin etg
COPY --from=build /src/build/etg-gateway /src/build/etg-collector /src/build/etg-chaos-proxy /usr/local/bin/
COPY scripts/make_certs.sh scripts/make_udp_keys.sh /usr/local/bin/
USER etg
CMD ["etg-collector", "--help"]
