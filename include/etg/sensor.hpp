// Simulated sensors. Deterministic (seeded xorshift) so runs are repeatable,
// and allocation-free so they can sit on the producer hot path.
#pragma once

#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>

#include "etg/protocol.hpp"

namespace etg {

// xorshift64*: tiny, fast, good enough for noise and fault injection.
class XorShift64 {
public:
    explicit XorShift64(std::uint64_t seed) noexcept : state_(seed ? seed : 0x9E3779B97F4A7C15ull) {}
    std::uint64_t next() noexcept {
        state_ ^= state_ >> 12;
        state_ ^= state_ << 25;
        state_ ^= state_ >> 27;
        return state_ * 0x2545F4914F6CDD1Dull;
    }
    // Uniform in [0, 1).
    double uniform() noexcept { return static_cast<double>(next() >> 11) * (1.0 / 9007199254740992.0); }

private:
    std::uint64_t state_;
};

class SensorBank {
public:
    static constexpr std::size_t kMaxSensors = 16;

    SensorBank(std::size_t num_sensors, std::uint64_t seed) noexcept
        : count_(num_sensors == 0 ? 1 : (num_sensors > kMaxSensors ? kMaxSensors : num_sensors)),
          rng_(seed) {
        static constexpr proto::SensorKind kKinds[] = {
            proto::SensorKind::Temperature, proto::SensorKind::Humidity, proto::SensorKind::Pressure,
            proto::SensorKind::AccelX,      proto::SensorKind::AccelY,   proto::SensorKind::AccelZ,
        };
        for (std::size_t i = 0; i < count_; ++i) {
            sensors_[i].id = static_cast<std::uint16_t>(i + 1);
            sensors_[i].kind = kKinds[i % (sizeof(kKinds) / sizeof(kKinds[0]))];
            // Drawn from the seed (which defaults to one per device), so each
            // device's sensors start their cycles at different points and
            // sit at slightly different levels: three devices don't produce
            // three identical curves, and a given seed still repeats exactly.
            sensors_[i].phase = static_cast<double>(i) * 0.7 + kTwoPi * rng_.uniform();
            sensors_[i].offset = rng_.uniform() - 0.5;  // -0.5 .. 0.5, scaled per kind
        }
    }

    std::size_t size() const noexcept { return count_; }

    // Round-robins across sensors, one reading per call.
    proto::Reading next(std::uint64_t timestamp_us) noexcept {
        Sensor& s = sensors_[cursor_];
        cursor_ = (cursor_ + 1 == count_) ? 0 : cursor_ + 1;

        const double t = static_cast<double>(timestamp_us) * 1e-6;
        const double noise = rng_.uniform() - 0.5;
        double v = 0.0;
        switch (s.kind) {
            case proto::SensorKind::Temperature:  // 25 C +/- 2, swinging +/- 5
                v = 25.0 + 4.0 * s.offset + 5.0 * std::sin(0.1 * t + s.phase) + 0.2 * noise;
                break;
            case proto::SensorKind::Humidity:  // 45 % +/- 5, swinging +/- 10
                v = 45.0 + 10.0 * s.offset + 10.0 * std::sin(0.05 * t + s.phase) + 0.5 * noise;
                break;
            case proto::SensorKind::Pressure:  // 1013.25 hPa +/- 2, swinging +/- 2
                v = 1013.25 + 4.0 * s.offset + 2.0 * std::sin(0.01 * t + s.phase) + 0.1 * noise;
                break;
            case proto::SensorKind::AccelZ:      v = 9.81 + 0.3 * noise; break;
            default:                             v = 0.5 * std::sin(5.0 * t + s.phase) + 0.3 * noise; break;
        }
        proto::Reading r;
        r.timestamp_us = timestamp_us;
        r.value = static_cast<float>(v);
        r.sensor_id = s.id;
        r.kind = s.kind;
        return r;
    }

private:
    struct Sensor {
        std::uint16_t id = 0;
        proto::SensorKind kind = proto::SensorKind::Temperature;
        double phase = 0.0;
        double offset = 0.0;  // per-sensor level, -0.5 .. 0.5
    };
    static constexpr double kTwoPi = 6.283185307179586;
    std::array<Sensor, kMaxSensors> sensors_{};
    std::size_t count_;
    std::size_t cursor_ = 0;
    XorShift64 rng_;
};

}  // namespace etg
