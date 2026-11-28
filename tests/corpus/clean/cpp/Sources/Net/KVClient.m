#import "KVClient.h"

#import <Foundation/Foundation.h>
#import <os/log.h>

NSString *const KVClientErrorDomain = @"KVClientErrorDomain";

@interface KVClient ()
@property (nonatomic, strong) NSURLSession *session;
@property (nonatomic, copy) NSURL *baseURL;
@property (nonatomic, strong) os_log_t log;
@end

@implementation KVClient

- (instancetype)initWithBaseURL:(NSURL *)baseURL {
    self = [super init];
    if (self) {
        _baseURL = [baseURL copy];
        NSURLSessionConfiguration *config = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        config.timeoutIntervalForRequest = 10;
        config.HTTPAdditionalHeaders = @{@"Accept": @"application/json"};
        _session = [NSURLSession sessionWithConfiguration:config];
        _log = os_log_create("dev.example.kvstore", "client");
    }
    return self;
}

- (NSURL *)URLForKey:(NSString *)key {
    NSString *escaped = [key stringByAddingPercentEncodingWithAllowedCharacters:
                                 [NSCharacterSet URLPathAllowedCharacterSet]];
    return [self.baseURL URLByAppendingPathComponent:[@"keys/" stringByAppendingString:escaped]];
}

- (void)valueForKey:(NSString *)key completion:(void (^)(NSString *_Nullable, NSError *_Nullable))completion {
    NSURL *url = [self URLForKey:key];
    NSLog(@"GET %@", url);
    NSURLSessionDataTask *task = [self.session dataTaskWithURL:url
                                             completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        if (error != nil) {
            NSLog(@"request failed: %@", error.localizedDescription);
            completion(nil, error);
            return;
        }
        NSHTTPURLResponse *http = (NSHTTPURLResponse *)response;
        if (http.statusCode == 404) {
            completion(nil, nil);
            return;
        }
        if (http.statusCode != 200) {
            NSString *message = [NSHTTPURLResponse localizedStringForStatusCode:http.statusCode];
            NSLog(@"%@", message);
            completion(nil, [NSError errorWithDomain:KVClientErrorDomain
                                                code:http.statusCode
                                            userInfo:@{NSLocalizedDescriptionKey: message}]);
            return;
        }
        NSString *value = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        completion(value, nil);
    }];
    [task resume];
}

- (void)setValue:(NSString *)value forKey:(NSString *)key completion:(void (^)(NSError *_Nullable))completion {
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:[self URLForKey:key]];
    request.HTTPMethod = @"PUT";
    request.HTTPBody = [value dataUsingEncoding:NSUTF8StringEncoding];
    [request setValue:@"text/plain; charset=utf-8" forHTTPHeaderField:@"Content-Type"];
    os_log_info(self.log, "PUT %{public}@", key);
    [[self.session dataTaskWithRequest:request
                     completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        completion(error);
    }] resume];
}

- (void)deleteKey:(NSString *)key completion:(void (^)(BOOL, NSError *_Nullable))completion {
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:[self URLForKey:key]];
    request.HTTPMethod = @"DELETE";
    [[self.session dataTaskWithRequest:request
                     completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        NSHTTPURLResponse *http = (NSHTTPURLResponse *)response;
        completion(error == nil && http.statusCode == 204, error);
    }] resume];
}

- (NSString *)debugDescription {
    return [NSString stringWithFormat:@"<KVClient %p base=%@>", self, self.baseURL];
}

- (void)logSummary:(NSString *)summary {
    // NSLog(summary) would treat % in the summary as a format.
    NSLog(@"%@", summary);
}

- (void)invalidate {
    [self.session invalidateAndCancel];
}

@end
