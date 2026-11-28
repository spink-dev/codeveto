#include "kvstore/store.hpp"

#include <gtest/gtest.h>

#include <cstdio>
#include <cstring>
#include <thread>

using namespace std::chrono_literals;

namespace kvstore {
namespace {

TEST(StoreTest, PutThenGet) {
    Store store;
    store.put("alpha", "1");
    auto value = store.get("alpha");
    ASSERT_TRUE(value.has_value());
    EXPECT_EQ(*value, "1");
}

TEST(StoreTest, MissingKeyCountsAMiss) {
    Store store;
    EXPECT_FALSE(store.get("nope").has_value());
    EXPECT_EQ(store.stats().misses, 1u);
}

TEST(StoreTest, ExpiredEntryIsGone) {
    Store store;
    store.put_for("session", "abc", 1ms);
    std::this_thread::sleep_for(5ms);
    EXPECT_FALSE(store.get("session").has_value());
    EXPECT_EQ(store.stats().expired, 1u);
}

TEST(StoreTest, PurgeRemovesOnlyExpired) {
    Store store;
    store.put("keep", "1");
    store.put_for("drop", "2", 1ms);
    std::this_thread::sleep_for(5ms);
    EXPECT_EQ(store.purge_expired(), 1u);
    EXPECT_EQ(store.size(), 1u);
}

TEST(StoreTest, KeysWithPrefix) {
    Store store;
    store.put("user:1", "a");
    store.put("user:2", "b");
    store.put("order:1", "c");
    auto keys = store.keys_with_prefix("user:");
    EXPECT_EQ(keys.size(), 2u);
}

TEST(StoreTest, CopyKeyTruncatesAndTerminates) {
    char record[64];
    std::memset(record, 'x', sizeof record);
    const std::string longkey(100, 'k');
    copy_key(record, longkey);
    EXPECT_EQ(std::strlen(record), sizeof record - 1);
}

TEST(StoreTest, CopyKeyClearsTail) {
    char record[64];
    std::memset(record, 0x7f, sizeof record);
    copy_key(record, "id");
    EXPECT_STREQ(record, "id");
    EXPECT_EQ(record[63], '\0');
}

TEST(StoreTest, FormatsStatsLine) {
    Store store;
    store.put("a", "1");
    (void)store.get("a");
    char buf[64];
    std::snprintf(buf, sizeof buf, "hits=%zu", store.stats().hits);
    EXPECT_STREQ(buf, "hits=1");
}

TEST(StoreTest, ConcurrentReaders) {
    Store store;
    for (int i = 0; i < 100; ++i) {
        store.put("k" + std::to_string(i), std::to_string(i));
    }
    std::vector<std::thread> readers;
    for (int t = 0; t < 4; ++t) {
        readers.emplace_back([&store] {
            for (int i = 0; i < 100; ++i) {
                (void)store.get("k" + std::to_string(i));
            }
        });
    }
    for (auto& r : readers) r.join();
    EXPECT_EQ(store.stats().hits, 400u);
}

}  // namespace
}  // namespace kvstore
