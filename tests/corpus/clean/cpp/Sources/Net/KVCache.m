#import "KVCache.h"

#import <Foundation/Foundation.h>
#include <string.h>

static const NSUInteger KVCacheDefaultLimit = 256;

@interface KVCacheEntry : NSObject
@property (nonatomic, copy) NSString *value;
@property (nonatomic, strong) NSDate *expires;
@end

@implementation KVCacheEntry
@end

@interface KVCache ()
@property (nonatomic, strong) NSMutableDictionary<NSString *, KVCacheEntry *> *entries;
@property (nonatomic, strong) NSMutableArray<NSString *> *order;
@property (nonatomic, strong) dispatch_queue_t queue;
@end

@implementation KVCache

- (instancetype)init {
    return [self initWithLimit:KVCacheDefaultLimit];
}

- (instancetype)initWithLimit:(NSUInteger)limit {
    self = [super init];
    if (self) {
        _limit = limit;
        _entries = [NSMutableDictionary dictionary];
        _order = [NSMutableArray array];
        _queue = dispatch_queue_create("dev.example.kvcache", DISPATCH_QUEUE_CONCURRENT);
    }
    return self;
}

- (nullable NSString *)objectForKey:(NSString *)key {
    __block NSString *result = nil;
    dispatch_sync(self.queue, ^{
        KVCacheEntry *entry = self.entries[key];
        if (entry != nil && (entry.expires == nil || [entry.expires timeIntervalSinceNow] > 0)) {
            result = entry.value;
        }
    });
    return result;
}

- (void)setObject:(NSString *)value forKey:(NSString *)key ttl:(NSTimeInterval)ttl {
    dispatch_barrier_async(self.queue, ^{
        KVCacheEntry *entry = [KVCacheEntry new];
        entry.value = value;
        entry.expires = ttl > 0 ? [NSDate dateWithTimeIntervalSinceNow:ttl] : nil;
        if (self.entries[key] == nil) {
            [self.order addObject:key];
        }
        self.entries[key] = entry;
        [self evictIfNeeded];
    });
}

- (void)evictIfNeeded {
    while (self.order.count > self.limit) {
        NSString *oldest = self.order.firstObject;
        [self.order removeObjectAtIndex:0];
        [self.entries removeObjectForKey:oldest];
    }
}

- (void)removeAllObjects {
    dispatch_barrier_async(self.queue, ^{
        [self.entries removeAllObjects];
        [self.order removeAllObjects];
    });
}

- (NSData *)fingerprintForKey:(NSString *)key {
    unsigned char digest[16];
    memset(digest, 0, sizeof digest);
    const char *bytes = key.UTF8String;
    size_t len = strlen(bytes);
    for (size_t i = 0; i < len; i++) {
        digest[i % sizeof digest] ^= (unsigned char)bytes[i];
    }
    return [NSData dataWithBytes:digest length:sizeof digest];
}

- (NSString *)describeKey:(NSString *)key {
    char buffer[64];
    const char *utf8 = key.UTF8String;
    snprintf(buffer, sizeof buffer, "key(%s)", utf8);
    return [NSString stringWithUTF8String:buffer];
}

- (NSUInteger)count {
    __block NSUInteger count = 0;
    dispatch_sync(self.queue, ^{
        count = self.entries.count;
    });
    return count;
}

@end
