#include "kvstore/store.hpp"

#include <algorithm>
#include <cstdio>
#include <iostream>
#include <sstream>

using namespace std;

namespace kvstore {

void Store::put(string key, string value) {
    unique_lock lock(mutex_);
    entries_[move(key)] = detail::Entry{move(value), nullopt};
}

void Store::put_for(string key, string value, Clock::duration ttl) {
    unique_lock lock(mutex_);
    entries_[move(key)] = detail::Entry{move(value), Clock::now() + ttl};
}

optional<string> Store::get(string_view key) {
    unique_lock lock(mutex_);
    auto it = entries_.find(string(key));
    if (it == entries_.end()) {
        ++stats_.misses;
        return nullopt;
    }
    if (it->second.expired(Clock::now())) {
        entries_.erase(it);
        ++stats_.expired;
        ++stats_.misses;
        return nullopt;
    }
    ++stats_.hits;
    return it->second.value;
}

bool Store::erase(string_view key) {
    unique_lock lock(mutex_);
    return entries_.erase(string(key)) > 0;
}

size_t Store::size() const {
    shared_lock lock(mutex_);
    return entries_.size();
}

Stats Store::stats() const {
    shared_lock lock(mutex_);
    return stats_;
}

size_t Store::purge_expired() {
    unique_lock lock(mutex_);
    const auto now = Clock::now();
    size_t removed = 0;
    for (auto it = entries_.begin(); it != entries_.end();) {
        if (it->second.expired(now)) {
            it = entries_.erase(it);
            ++removed;
        } else {
            ++it;
        }
    }
    stats_.expired += removed;
    return removed;
}

namespace {

string escape(string_view text) {
    string out;
    out.reserve(text.size());
    for (char c : text) {
        switch (c) {
            case '\n': out += "\\n"; break;
            case '\t': out += "\\t"; break;
            case '"': out += "\\\""; break;
            default: out += c;
        }
    }
    return out;
}

}  // namespace

string dump_json(const Store& store) {
    ostringstream os;
    os << '{';
    bool first = true;
    store.for_each([&](const string& key, const string& value) {
        if (!first) os << ',';
        first = false;
        os << '"' << escape(key) << "\":\"" << escape(value) << '"';
    });
    os << '}';
    return os.str();
}

void print_stats(const Store& store, FILE* out) {
    const auto s = store.stats();
    char line[128];
    const int n = snprintf(line, sizeof line, "hits=%zu misses=%zu expired=%zu\n",
                           s.hits, s.misses, s.expired);
    if (n > 0) {
        fputs(line, out);
    }
    fprintf(out, "%s", "-- end of stats --\n");
}

void print_keys(const Store& store, string_view prefix) {
    auto keys = store.keys_with_prefix(prefix);
    sort(keys.begin(), keys.end());
    for (const auto& key : keys) {
        cout << key << '\n';
    }
    printf("%zu keys\n", keys.size());
}

}  // namespace kvstore
