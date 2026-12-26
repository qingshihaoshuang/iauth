#import <Foundation/Foundation.h>
#import <objc/runtime.h>

static NSString *const kWizMarker = @"idroid.wizard.captured";

static NSString *WizPath(void) {
    static NSString *path = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSString *jb = @"/var/jb/tmp/finance-wizard.log";
        NSFileManager *fm = NSFileManager.defaultManager;
        if ([fm fileExistsAtPath:@"/var/jb/tmp"] || [fm createDirectoryAtPath:@"/var/jb/tmp" withIntermediateDirectories:YES attributes:nil error:nil]) {
            if (![fm fileExistsAtPath:jb]) [fm createFileAtPath:jb contents:nil attributes:nil];
            if ([fm isWritableFileAtPath:jb]) {
                path = jb;
                return;
            }
        }
        path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"finance-wizard.log"];
    });
    return path;
}

static void WizLog(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    NSLog(@"[wizard-fix] %@", message);
    @try {
        NSString *line = [NSString stringWithFormat:@"%@ %@\n", [NSDate date], message];
        NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding];
        NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:WizPath()];
        if (handle) {
            [handle seekToEndOfFile];
            [handle writeData:data];
            [handle closeFile];
        } else {
            [data writeToFile:WizPath() atomically:YES];
        }
    } @catch (NSException *e) {
        NSLog(@"[wizard-fix] log failed: %@", e.name);
    }
}

static BOOL WizSensitiveKey(NSString *key) {
    if (![key isKindOfClass:NSString.class]) return YES;
    NSString *k = key.lowercaseString;
    static NSArray<NSString *> *words;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        words = @[@"password", @"token", @"cookie", @"authorization", @"secret", @"signature",
                  @"kbsync", @"card", @"credit", @"cvv", @"accountnumber", @"phone",
                  @"email", @"appleid", @"mz_at", @"x-token"];
    });
    for (NSString *w in words) {
        if ([k containsString:w]) return YES;
    }
    return NO;
}

static NSSet<NSString *> *WizAllowedKeys(void) {
    static NSSet *keys;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        keys = [NSSet setWithArray:@[
            @"failureType", @"status", @"errorNumber", @"errorMessageKey", @"customerMessage",
            @"dialogId", @"messageCode", @"eventType", @"mtTopic", @"actionUrl", @"kind",
            @"subtarget", @"target", @"url", @"AMSStatusCode", @"AMSServerErrorCode",
            @"AMSDescription", @"AMSFailureReason", @"NSLocalizedDescription",
            @"NSLocalizedFailureReason", @"domain", @"code", @"http", @"path", @"host",
            @"queryNames", @"mimeType", @"bodyLength", @"title", @"formActions",
            @"inputNames", @"options", @"defaultButton", @"okButtonString",
            @"cancelButtonString", @"initialCheckboxValue", @"m-allowed"
        ]];
    });
    return keys;
}

static NSString *WizQueryNames(NSURL *url) {
    NSURLComponents *components = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    for (NSURLQueryItem *item in components.queryItems) {
        if (item.name.length) [names addObject:item.name];
    }
    return names.count ? [names componentsJoinedByString:@","] : @"none";
}

static NSString *WizSafeURL(id value) {
    if (![value isKindOfClass:NSString.class]) return nil;
    NSString *s = (NSString *)value;
    NSURL *url = [NSURL URLWithString:s];
    if (!url || !url.host) {
        return [NSString stringWithFormat:@"<url-string len=%lu>", (unsigned long)s.length];
    }
    return [NSString stringWithFormat:@"%@://%@%@?names=%@",
            url.scheme ?: @"https", url.host, url.path ?: @"/", WizQueryNames(url)];
}

static id WizSanitize(id object, NSString *key, NSUInteger depth);

static NSString *WizErrorInfo(NSError *error, NSUInteger depth) {
    if (!error || depth > 3) return @"<error-depth>";
    NSMutableDictionary *info = [NSMutableDictionary dictionary];
    info[@"domain"] = error.domain ?: @"nil";
    info[@"code"] = @(error.code);
    if (error.userInfo.count) {
        info[@"userInfo"] = WizSanitize(error.userInfo, @"userInfo", depth + 1);
    }
    NSError *underlying = error.userInfo[NSUnderlyingErrorKey];
    if ([underlying isKindOfClass:NSError.class]) {
        info[@"underlying"] = WizErrorInfo(underlying, depth + 1);
    }
    NSError *multiple = error.userInfo[@"NSMultipleUnderlyingErrorsKey"];
    if ([multiple isKindOfClass:NSArray.class]) {
        NSMutableArray *arr = [NSMutableArray array];
        for (id item in (NSArray *)multiple) {
            if ([item isKindOfClass:NSError.class]) [arr addObject:WizErrorInfo(item, depth + 1)];
        }
        if (arr.count) info[@"multipleUnderlying"] = arr;
    }
    NSError *amsUnderlying = error.userInfo[@"AMSUnderlyingError"];
    if ([amsUnderlying isKindOfClass:NSError.class]) {
        info[@"amsUnderlying"] = WizErrorInfo(amsUnderlying, depth + 1);
    }
    return info.description;
}

static id WizSanitize(id object, NSString *key, NSUInteger depth) {
    if (depth > 6) return @"<depth>";
    if (!object || object == NSNull.null) return @"null";

    if ([object isKindOfClass:NSError.class]) {
        return WizErrorInfo((NSError *)object, depth + 1);
    }
    if ([object isKindOfClass:NSDictionary.class]) {
        NSDictionary *dict = (NSDictionary *)object;
        NSMutableDictionary *out = [NSMutableDictionary dictionaryWithCapacity:dict.count];
        for (id k in dict) {
            NSString *ks = [k isKindOfClass:NSString.class] ? k : [k description];
            if (WizSensitiveKey(ks)) {
                out[ks] = @"<redacted>";
            } else {
                out[ks] = WizSanitize(dict[k], ks, depth + 1);
            }
        }
        return out;
    }
    if ([object isKindOfClass:NSArray.class]) {
        NSArray *arr = (NSArray *)object;
        NSMutableArray *out = [NSMutableArray arrayWithCapacity:MIN(arr.count, 40UL)];
        NSUInteger count = 0;
        for (id item in arr) {
            if (count++ >= 40) { [out addObject:@"<truncated>"]; break; }
            [out addObject:WizSanitize(item, key, depth + 1)];
        }
        return out;
    }

    NSString *lowerKey = key.lowercaseString;
    if ([lowerKey containsString:@"url"]) {
        NSString *safeURL = WizSafeURL(object);
        if (safeURL) return safeURL;
    }

    if ([key isKindOfClass:NSString.class] && [[WizAllowedKeys set] containsObject:key]) {
        if ([object isKindOfClass:NSString.class]) {
            NSString *s = (NSString *)object;
            return s.length > 500 ? [s substringToIndex:500] : s;
        }
        if ([object isKindOfClass:NSNumber.class]) return object;
        return [object description] ?: @"<value>";
    }
    return [NSString stringWithFormat:@"<%@>", [object class]];
}

static NSArray<NSString *> *WizRegexMatches(NSString *pattern, NSString *text, NSUInteger group) {
    if (!text.length) return @[];
    NSError *error = nil;
    NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:pattern
                                                                        options:NSRegularExpressionCaseInsensitive
                                                                          error:&error];
    if (!re) return @[];
    NSMutableArray<NSString *> *results = [NSMutableArray array];
    [re enumerateMatchesInString:text options:0 range:NSMakeRange(0, text.length) usingBlock:^(NSTextCheckingResult *match, NSMatchingFlags flags, BOOL *stop) {
        if (match.numberOfRanges > group && NSMaxRange([match rangeAtIndex:group]) <= text.length) {
            NSRange range = [match rangeAtIndex:group];
            NSString *value = [text substringWithRange:range];
            if (value.length && results.count < 80) [results addObject:value];
        }
    }];
    return results;
}

static NSString *WizHTMLSummary(NSData *data) {
    NSString *html = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    if (!html.length) html = [[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding];
    if (!html.length) return [NSString stringWithFormat:@"<binary len=%lu>", (unsigned long)data.length];

    NSMutableDictionary *summary = [NSMutableDictionary dictionary];
    summary[@"title"] = WizRegexMatches(@"<title[^>]*>(.*?)</title>", html, 1).firstObject ?: @"";
    summary[@"formActions"] = WizRegexMatches(@"<form[^>]+action=\"([^\"]+)\"", html, 1);
    NSMutableArray *names = [NSMutableArray array];
    [names addObjectsFromArray:WizRegexMatches(@"<(?:input|select|textarea)[^>]+name=\"([^\"]+)\"", html, 1)];
    [names addObjectsFromArray:WizRegexMatches(@"<(?:input|select|textarea)[^>]+name='([^']+)'", html, 1)];
    summary[@"inputNames"] = names;
    NSError *jsonError = nil;
    NSData *json = [NSJSONSerialization dataWithJSONObject:summary options:0 error:&jsonError];
    return json ? [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding] : summary.description;
}

static void WizLogTransaction(NSURLRequest *request, NSHTTPURLResponse *response, NSData *data, NSError *error) {
    @try {
        NSMutableString *log = [NSMutableString string];
        NSURL *url = request.URL;
        [log appendFormat:@"\n=== convertWizard %@ %@%@ ===\n",
         request.HTTPMethod ?: @"?", url.host ?: @"?", url.path ?: @"/"];
        [log appendFormat:@"queryNames=%@\n", WizQueryNames(url)];
        [log appendFormat:@"response http=%ld mime=%@ len=%lu\n",
         (long)response.statusCode, response.MIMEType ?: @"none", (unsigned long)data.length];

        if (error) {
            [log appendFormat:@"error=%@\n", WizErrorInfo(error, 0)];
        }
        if (data.length) {
            id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            if (!parsed) {
                parsed = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:nil];
            }
            if (parsed) {
                id sanitized = WizSanitize(parsed, nil, 0);
                NSError *jsonError = nil;
                NSData *pretty = [NSJSONSerialization dataWithJSONObject:sanitized
                                                                   options:NSJSONWritingPrettyPrinted
                                                                     error:&jsonError];
                if (pretty) {
                    [log appendString:[[NSString alloc] initWithData:pretty encoding:NSUTF8StringEncoding]];
                } else {
                    [log appendString:[sanitized description]];
                }
            } else {
                [log appendFormat:@"htmlSummary=%@\n", WizHTMLSummary(data)];
            }
        }
        WizLog(@"%@", log);
    } @catch (NSException *e) {
        WizLog(@"transaction logging exception: %@", e.name);
    }
}

@interface WizURLProtocol : NSURLProtocol <NSURLSessionDataDelegate>
@property (nonatomic, strong) NSURLSession *wizSession;
@property (nonatomic, strong) NSURLSessionDataTask *wizTask;
@property (nonatomic, strong) NSMutableData *wizData;
@property (nonatomic, strong) NSHTTPURLResponse *wizResponse;
@end

@implementation WizURLProtocol

+ (BOOL)canInitWithRequest:(NSURLRequest *)request {
    if ([NSURLProtocol propertyForKey:kWizMarker inRequest:request]) return NO;
    NSURL *url = request.URL;
    if (!url || !url.host || !url.path) return NO;
    if (![[url.host lowercaseString] containsString:@"buy.itunes.apple.com"]) return NO;
    return [url.path containsString:@"convertWizard"];
}

+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request {
    return request;
}

- (void)startLoading {
    NSMutableURLRequest *copy = [self.request mutableCopy];
    copy.HTTPShouldHandleCookies = NO;
    [NSURLProtocol setProperty:@YES forKey:kWizMarker inRequest:copy];

    self.wizData = [NSMutableData data];
    NSURLSessionConfiguration *config = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    config.protocolClasses = @[];
    self.wizSession = [NSURLSession sessionWithConfiguration:config delegate:self delegateQueue:nil];
    self.wizTask = [self.wizSession dataTaskWithRequest:copy];
    WizLog(@"start %@ queryNames=%@", copy.HTTPMethod, WizQueryNames(copy.URL));
    [self.wizTask resume];
}

- (void)stopLoading {
    [self.wizTask cancel];
    [self.wizSession invalidateAndCancel];
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)dataTask
 didReceiveResponse:(NSURLResponse *)response
 completionHandler:(void (^)(NSURLSessionResponseDisposition))completionHandler {
    if ([response isKindOfClass:NSHTTPURLResponse.class]) self.wizResponse = (NSHTTPURLResponse *)response;
    [self.client URLProtocol:self didReceiveResponse:response cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    completionHandler(NSURLSessionResponseAllow);
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)dataTask didReceiveData:(NSData *)data {
    if (data.length && self.wizData.length < 524288) [self.wizData appendData:data];
    [self.client URLProtocol:self didLoadData:data];
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task
 willPerformHTTPRedirection:(NSHTTPURLResponse *)response newRequest:(NSURLRequest *)request
 completionHandler:(void (^)(NSURLRequest * _Nullable))completionHandler {
    WizLog(@"redirect http=%ld locationPath=%@ queryNames=%@",
           (long)response.statusCode, request.URL.path ?: @"?", WizQueryNames(request.URL));
    [self.client URLProtocol:self wasRedirectedToRequest:request redirectResponse:response];
    completionHandler(nil);
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
    WizLogTransaction(self.request, self.wizResponse, self.wizData, error);
    if (error) {
        [self.client URLProtocol:self didFailWithError:error];
    } else {
        [self.client URLProtocolDidFinishLoading:self];
    }
}

@end

static void WizInjectConfiguration(NSURLSessionConfiguration *config) {
    if (!config) return;
    Class cls = WizURLProtocol.class;
    if (![config.protocolClasses containsObject:cls]) {
        NSArray *existing = config.protocolClasses ?: @[];
        config.protocolClasses = [@[cls] arrayByAddingObjectsFromArray:existing];
    }
}

typedef NSURLSession *(*WizSessionConfig1)(id, SEL, NSURLSessionConfiguration *);
typedef NSURLSession *(*WizSessionConfig2)(id, SEL, NSURLSessionConfiguration *, id, NSOperationQueue *);
static WizSessionConfig1 wizOriginalConfig1 = NULL;
static WizSessionConfig2 wizOriginalConfig2 = NULL;

static NSURLSession *wizHookConfig1(id self, SEL _cmd, NSURLSessionConfiguration *config) {
    WizInjectConfiguration(config);
    return wizOriginalConfig1(self, _cmd, config);
}

static NSURLSession *wizHookConfig2(id self, SEL _cmd, NSURLSessionConfiguration *config, id delegate, NSOperationQueue *queue) {
    WizInjectConfiguration(config);
    return wizOriginalConfig2(self, _cmd, config, delegate, queue);
}

static void WizInstallSessionHooks(void) {
    Class meta = object_getClass(NSURLSession.class);
    (void)meta;
    Method m1 = class_getClassMethod(NSURLSession.class, @selector(sessionWithConfiguration:));
    if (m1) {
        wizOriginalConfig1 = (WizSessionConfig1)method_getImplementation(m1);
        method_setImplementation(m1, (IMP)wizHookConfig1);
    }
    Method m2 = class_getClassMethod(NSURLSession.class, @selector(sessionWithConfiguration:delegate:delegateQueue:));
    if (m2) {
        wizOriginalConfig2 = (WizSessionConfig2)method_getImplementation(m2);
        method_setImplementation(m2, (IMP)wizHookConfig2);
    }
}

__attribute__((constructor)) static void WizMain(void) {
    @autoreleasepool {
        NSString *process = NSProcessInfo.processInfo.processName.lowercaseString;
        if (!([process containsString:@"appstore"] ||
              [process containsString:@"appstored"] ||
              [process containsString:@"itunesstored"])) {
            return;
        }
        WizInstallSessionHooks();
        WizLog(@"finance-wizard diagnostic loaded in %@", process);
    }
}
