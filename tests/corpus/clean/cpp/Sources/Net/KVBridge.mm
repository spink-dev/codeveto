// Objective-C++ bridge between the C++ store and Cocoa callers.

#import "KVBridge.h"

#import <Foundation/Foundation.h>

#include <cstdio>
#include <cstring>
#include <memory>
#include <string>

#include "kvstore/store.hpp"

namespace {

std::string ToStd(NSString *text) {
    if (text == nil) {
        return {};
    }
    const char *utf8 = text.UTF8String;
    return std::string(utf8, std::strlen(utf8));
}

NSString *ToNS(const std::string &text) {
    return [[NSString alloc] initWithBytes:text.data()
                                    length:text.size()
                                  encoding:NSUTF8StringEncoding];
}

}  // namespace

@implementation KVBridge {
    std::unique_ptr<kvstore::Store> _store;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _store = std::make_unique<kvstore::Store>();
    }
    return self;
}

- (void)setString:(NSString *)value forKey:(NSString *)key {
    _store->put(ToStd(key), ToStd(value));
}

- (void)setString:(NSString *)value forKey:(NSString *)key ttl:(NSTimeInterval)ttl {
    using namespace std::chrono;
    auto duration = duration_cast<kvstore::Clock::duration>(duration<double>(ttl));
    _store->put_for(ToStd(key), ToStd(value), duration);
}

- (nullable NSString *)stringForKey:(NSString *)key {
    auto value = _store->get(ToStd(key));
    return value ? ToNS(*value) : nil;
}

- (BOOL)removeKey:(NSString *)key {
    return _store->erase(ToStd(key)) ? YES : NO;
}

- (NSArray<NSString *> *)keysWithPrefix:(NSString *)prefix {
    NSMutableArray<NSString *> *result = [NSMutableArray array];
    for (const auto &key : _store->keys_with_prefix(ToStd(prefix))) {
        [result addObject:ToNS(key)];
    }
    return result;
}

- (NSString *)statsLine {
    const auto stats = _store->stats();
    char line[96];
    std::snprintf(line, sizeof line, "hits=%zu misses=%zu", stats.hits, stats.misses);
    NSLog(@"stats: %s", line);
    return [NSString stringWithUTF8String:line];
}

- (NSDictionary<NSString *, NSString *> *)snapshot {
    NSMutableDictionary<NSString *, NSString *> *result = [NSMutableDictionary dictionary];
    _store->for_each([result](const std::string &key, const std::string &value) {
        result[ToNS(key)] = ToNS(value);
    });
    return [result copy];
}

- (void)importDictionary:(NSDictionary<NSString *, NSString *> *)values {
    [values enumerateKeysAndObjectsUsingBlock:^(NSString *key, NSString *value, BOOL *stop) {
        if (key.length == 0) {
            NSLog(@"skipping empty key for value %@", value);
            return;
        }
        self->_store->put(ToStd(key), ToStd(value));
    }];
}

- (NSUInteger)purgeExpired {
    const auto removed = _store->purge_expired();
    if (removed > 0) {
        NSLog(@"purged %zu expired entries", removed);
    }
    return static_cast<NSUInteger>(removed);
}

- (NSUInteger)count {
    return static_cast<NSUInteger>(_store->size());
}

- (void)logKeys {
    _store->for_each([](const std::string &key, const std::string &value) {
        NSLog(@"%s=%s", key.c_str(), value.c_str());
    });
}

@end
