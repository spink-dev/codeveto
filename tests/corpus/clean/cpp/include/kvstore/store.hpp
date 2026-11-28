#pragma once

// An in-memory key-value store with optional expiry.
//
// The header never says "using namespace std;" at namespace scope: that
// would leak into every file including it. Function bodies below use
// local using-directives where they help readability.

#include <chrono>
#include <cstddef>
#include <cstring>
#include <functional>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace kvstore {

using Clock = std::chrono::steady_clock;
using std::string;
using std::string_view;

namespace detail {

struct Entry {
    string value;
    std::optional<Clock::time_point> expires;

    [[nodiscard]] bool expired(Clock::time_point now) const noexcept {
        return expires.has_value() && *expires <= now;
    }
};

inline std::size_t hash_key(string_view key) noexcept {
    return std::hash<string_view>{}(key);
}

}  // namespace detail

struct Stats {
    std::size_t hits = 0;
    std::size_t misses = 0;
    std::size_t expired = 0;
};

class Store {
public:
    Store() = default;
    Store(const Store&) = delete;
    Store& operator=(const Store&) = delete;

    void put(string key, string value);
    void put_for(string key, string value, Clock::duration ttl);
    [[nodiscard]] std::optional<string> get(string_view key);
    bool erase(string_view key);
    [[nodiscard]] std::size_t size() const;
    [[nodiscard]] Stats stats() const;
    std::size_t purge_expired();

    template <typename Fn>
    void for_each(Fn&& fn) const {
        std::shared_lock lock(mutex_);
        const auto now = Clock::now();
        for (const auto& [key, entry] : entries_) {
            if (!entry.expired(now)) {
                fn(key, entry.value);
            }
        }
    }

    [[nodiscard]] std::vector<string> keys_with_prefix(string_view prefix) const {
        using namespace std::literals;
        std::vector<string> out;
        for_each([&](const string& key, const string&) {
            if (key.compare(0, prefix.size(), prefix) == 0) {
                out.push_back(key);
            }
        });
        return out;
    }

private:
    mutable std::shared_mutex mutex_;
    std::unordered_map<string, detail::Entry> entries_;
    Stats stats_;
};

// Copies key bytes into a fixed record; the caller guarantees size.
inline void copy_key(char (&dst)[64], string_view key) noexcept {
    const auto n = key.size() < sizeof dst - 1 ? key.size() : sizeof dst - 1;
    std::memcpy(dst, key.data(), n);
    std::memset(dst + n, 0, sizeof dst - n);
}

}  // namespace kvstore
