#import <Foundation/Foundation.h>
#import <objc/runtime.h>

static NSString *WizPath(void) {
    static NSString *path = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSString *jb = @"/var/jb/tmp/wizard-error.log";
        NSFileManager *fm = NSFileManager.defaultManager;
        BOOL dirOK = [fm fileExistsAtPath:@"/var/jb/tmp"] ||
                     [fm createDirectoryAtPath:@"/var/jb/tmp" withIntermediateDirectories:YES attributes:nil error:nil];
        if (dirOK) {
            if (![fm fileExistsAtPath:jb]) [fm createFileAtPath:jb contents:nil attributes:nil];
            if ([fm isWritableFileAtPath:jb]) {
                path = jb;
                return;
            }
        }
        path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"wizard-error.log"];
    });
    return path;
}

static void WizLog(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    NSLog(@"[wizard-error] %@", message);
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
        NSLog(@"[wizard-error] log failed: %@", e.name);
    }
}

static BOOL WizSensitiveKey(NSString *key) {
    if (![key isKindOfClass:NSString.class] || key.length == 0) return YES;
    NSString *k = key.lowercaseString;
    static NSArray<NSString *> *words;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        words = @[@"password", @"token", @"cookie", @"authorization", @"secret", @"signature",
                  @"kbsync", @"card", @"credit", @"cvv", @"accountnumber", @"phone",
                  @"email", @"appleid", @"mz_at", @"x-token", @"dsid", @"personid",
                  @"guid", @"serial", @"postal", @"zip", @"address", @"firstname",
                  @"lastname", @"fullname", @"street", @"city"];
    });
    for (NSString *w in words) {
        if ([k containsString:w]) return YES;
    }
    return NO;
}

static NSArray<NSString *> *WizRegexMatches(NSString *pattern, NSString *text, NSUInteger group) {
    if (![text isKindOfClass:NSString.class] || text.length == 0) return @[];
    NSError *error = nil;
    NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:pattern
                                                                        options:NSRegularExpressionCaseInsensitive
                                                                          error:&error];
    if (!re) return @[];
    NSMutableArray<NSString *> *results = [NSMutableArray array];
    [re enumerateMatchesInString:text options:0 range:NSMakeRange(0, text.length) usingBlock:^(NSTextCheckingResult *match, NSMatchingFlags flags, BOOL *stop) {
        if (match.numberOfRanges > group && NSMaxRange([match rangeAtIndex:group]) <= text.length) {
            NSString *value = [text substringWithRange:[match rangeAtIndex:group]];
            if (value.length && results.count < 80) [results addObject:value];
        }
    }];
    return results;
}

static NSString *WizQueryNames(NSURL *url) {
    if (![url isKindOfClass:NSURL.class]) return @"none";
    NSURLComponents *components = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    for (NSURLQueryItem *item in components.queryItems) {
        if (item.name.length) [names addObject:item.name];
    }
    return names.count ? [names componentsJoinedByString:@","] : @"none";
}

static NSString *WizSafeURLString(NSString *s) {
    if (![s isKindOfClass:NSString.class]) return [NSString stringWithFormat:@"<%@>", [s class]];
    NSURL *url = [NSURL URLWithString:s];
    if (!url || !url.host) return [NSString stringWithFormat:@"<url-string len=%lu>", (unsigned long)s.length];
    return [NSString stringWithFormat:@"%@://%@%@?names=%@",
            url.scheme ?: @"https", url.host, url.path ?: @"/", WizQueryNames(url)];
}

static id WizSanitize(id object, NSString *key, NSUInteger depth);

static NSString *WizErrorInfo(NSError *error, NSUInteger depth) {
    if (![error isKindOfClass:NSError.class]) return @"nil";
    if (depth > 4) return @"<error-depth>";

    NSMutableDictionary *info = [NSMutableDictionary dictionary];
    info[@"domain"] = error.domain ?: @"nil";
    info[@"code"] = @(error.code);

    if (error.userInfo.count) {
        NSMutableDictionary *ui = [NSMutableDictionary dictionaryWithCapacity:error.userInfo.count];
        [error.userInfo enumerateKeysAndObjectsUsingBlock:^(id rawKey, id value, BOOL *stop) {
            NSString *ks = [rawKey isKindOfClass:NSString.class] ? rawKey : [rawKey description];
            if (WizSensitiveKey(ks)) {
                ui[ks] = @"<redacted>";
            } else {
                ui[ks] = WizSanitize(value, ks, depth + 1);
            }
        }];
        info[@"userInfo"] = ui;
    }

    NSError *underlying = error.userInfo[NSUnderlyingErrorKey];
    if ([underlying isKindOfClass:NSError.class]) info[@"underlying"] = WizErrorInfo(underlying, depth + 1);

    NSArray *multiple = error.userInfo[@"NSMultipleUnderlyingErrorsKey"];
    if ([multiple isKindOfClass:NSArray.class]) {
        NSMutableArray *arr = [NSMutableArray array];
        for (id item in multiple) {
            if ([item isKindOfClass:NSError.class]) [arr addObject:WizErrorInfo(item, depth + 1)];
        }
        if (arr.count) info[@"multipleUnderlying"] = arr;
    }

    NSError *amsUnderlying = error.userInfo[@"AMSUnderlyingError"];
    if ([amsUnderlying isKindOfClass:NSError.class]) info[@"amsUnderlying"] = WizErrorInfo(amsUnderlying, depth + 1);

    NSError *jsonError = nil;
    NSData *json = [NSJSONSerialization dataWithJSONObject:info options:NSJSONWritingPrettyPrinted error:&jsonError];
    if (json) return [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding];
    return info.description;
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

static id WizSanitize(id object, NSString *key, NSUInteger depth) {
    if (depth > 7) return @"<depth>";
    if (!object || object == NSNull.null) return @"null";

    if ([object isKindOfClass:NSError.class]) return WizErrorInfo(object, depth + 1);
    if ([object isKindOfClass:NSURL.class]) return WizSafeURLString(((NSURL *)object).absoluteString);

    if ([object isKindOfClass:NSDictionary.class]) {
        NSDictionary *dict = (NSDictionary *)object;
        NSMutableDictionary *out = [NSMutableDictionary dictionaryWithCapacity:MIN(dict.count, 80UL)];
        NSUInteger count = 0;
        for (id rawKey in dict) {
            if (count++ >= 80) { out[@"<truncated-keys>"] = @(dict.count - 80); break; }
            NSString *ks = [rawKey isKindOfClass:NSString.class] ? rawKey : [rawKey description];
            if (WizSensitiveKey(ks)) out[ks] = @"<redacted>";
            else out[ks] = WizSanitize(dict[rawKey], ks, depth + 1);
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

    if ([object isKindOfClass:NSData.class]) {
        NSData *data = (NSData *)object;
        if (data.length == 0) return @"<empty-data>";
        if (data.length > 524288) return [NSString stringWithFormat:@"<data len=%lu>", (unsigned long)data.length];
        id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (!parsed) parsed = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:nil];
        if (parsed) return WizSanitize(parsed, key, depth + 1);
        return WizHTMLSummary(data);
    }

    if ([object isKindOfClass:NSNumber.class]) return object;

    NSString *lowerKey = key.lowercaseString ?: @"";
    if ([lowerKey containsString:@"url"]) return WizSafeURLString([object description]);

    static NSSet<NSString *> *allowed;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        allowed = [NSSet setWithArray:@[
            @"failureType", @"status", @"errorNumber", @"errorMessageKey", @"customerMessage",
            @"dialogId", @"messageCode", @"eventType", @"mtTopic", @"actionUrl", @"kind",
            @"subtarget", @"target", @"url", @"AMSStatusCode", @"AMSServerErrorCode",
            @"AMSHTTPStatusCode", @"AMSServerErrorDomain", @"AMSDescription",
            @"AMSFailureReason", @"NSLocalizedDescription", @"NSLocalizedFailureReason",
            @"domain", @"code", @"http", @"path", @"host", @"queryNames", @"mimeType",
            @"bodyLength", @"title", @"formActions", @"inputNames", @"options",
            @"defaultButton", @"okButtonString", @"cancelButtonString",
            @"initialCheckboxValue", @"m-allowed", @"AMSServerPayload", @"response",
            @"dialog", @"metrics", @"action", @"userInfo"
        ]];
    });

    BOOL messageLike = [lowerKey containsString:@"message"] ||
                       [lowerKey containsString:@"reason"] ||
                       [lowerKey containsString:@"description"] ||
                       [lowerKey containsString:@"title"] ||
                       [lowerKey containsString:@"action"] ||
                       [lowerKey containsString:@"target"] ||
                       [lowerKey containsString:@"subtarget"];
    if (([key isKindOfClass:NSString.class] && [allowed containsObject:key]) || messageLike) {
        NSString *s = [object description] ?: @"<value>";
        return s.length > 800 ? [s substringToIndex:800] : s;
    }
    return [NSString stringWithFormat:@"<%@>", [object class]];
}

static NSString *WizDataSummary(NSData *data) {
    if (![data isKindOfClass:NSData.class]) return @"<not-data>";
    if (data.length == 0) return @"len=0";
    if (data.length > 524288) return [NSString stringWithFormat:@"len=%lu truncated=1", (unsigned long)data.length];

    id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (!parsed) parsed = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:nil];
    id summary = parsed ? WizSanitize(parsed, @"body", 0) : WizHTMLSummary(data);
    NSError *jsonError = nil;
    NSData *json = [NSJSONSerialization dataWithJSONObject:summary options:NSJSONWritingPrettyPrinted error:&jsonError];
    if (json) return [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding];
    return [summary description];
}

static NSString *WizResultSummary(id result) {
    if (!result) return @"nil";
    NSMutableArray<NSString *> *parts = [NSMutableArray array];

    id response = [result respondsToSelector:@selector(response)] ? ((id (*)(id, SEL))objc_msgSend)(result, @selector(response)) : nil;
    if ([response isKindOfClass:NSHTTPURLResponse.class]) {
        NSHTTPURLResponse *hr = (NSHTTPURLResponse *)response;
        [parts addObject:[NSString stringWithFormat:@"http=%ld mime=%@ url=%@ headerNames=[%@]",
                         (long)hr.statusCode, hr.MIMEType ?: @"none",
                         WizSafeURLString(hr.URL.absoluteString),
                         [hr.allHeaderFields.allKeys componentsJoinedByString:@","] ?: @"none"]];
    } else {
        [parts addObject:[NSString stringWithFormat:@"responseClass=%@", [response class]]];
    }

    if ([result respondsToSelector:@selector(data)]) {
        id data = ((id (*)(id, SEL))objc_msgSend)(result, @selector(data));
        if ([data isKindOfClass:NSData.class]) {
            [parts addObject:[NSString stringWithFormat:@"data=%@", WizDataSummary(data)]];
        } else {
            [parts addObject:[NSString stringWithFormat:@"dataClass=%@", [data class]]];
        }
    }
    return [parts componentsJoinedByString:@"\n"];
}

typedef void (^WizRequestCompletion)(id result, NSError *error);
typedef id (*WizCreateTaskIMP)(id, SEL, id, unsigned long long, id, id, id);
static WizCreateTaskIMP wiz_orig_create_task = NULL;

static BOOL WizIsConvertWizardRequest(id request) {
    if (![request isKindOfClass:NSURLRequest.class]) return NO;
    NSURL *url = ((NSURLRequest *)request).URL;
    NSString *host = url.host.lowercaseString ?: @"";
    NSString *path = url.path.lowercaseString ?: @"";
    return [host containsString:@"buy.itunes.apple.com"] && [path containsString:@"convertwizard"];
}

static id WizHookCreateTask(id self, SEL _cmd, id request, unsigned long long signpostID,
                           id activity, id dataCreationBlock, id completionBlock) {
    if (WizIsConvertWizardRequest(request) && completionBlock) {
        NSURLRequest *r = (NSURLRequest *)request;
        WizRequestCompletion original = completionBlock;
        NSString *method = [r.HTTPMethod copy] ?: @"?";
        NSString *urlSummary = WizSafeURLString(r.URL.absoluteString);
        NSString *headerNames = [r.allHTTPHeaderFields.allKeys componentsJoinedByString:@","] ?: @"none";

        WizRequestCompletion wrapped = ^(id result, NSError *error) {
            @try {
                WizLog(@"AMS completion method=%@ url=%@ headers=[%@]\nresult=%@\nerror=%@",
                       method, urlSummary, headerNames,
                       WizResultSummary(result),
                       error ? WizErrorInfo(error, 0) : @"nil");
            } @catch (NSException *e) {
                WizLog(@"completion logging exception: %@", e.name);
            }
            original(result, error);
        };
        completionBlock = wrapped;
        WizLog(@"hooked AMS create task method=%@ url=%@ headers=[%@]", method, urlSummary, headerNames);
    }

    if (wiz_orig_create_task) {
        return wiz_orig_create_task(self, _cmd, request, signpostID, activity, dataCreationBlock, completionBlock);
    }
    return nil;
}

static void WizInstallAMSFilter(void) {
    Class cls = NSClassFromString(@"AMSURLSession");
    if (!cls) {
        WizLog(@"AMSURLSession class unavailable");
        return;
    }
    SEL sel = NSSelectorFromString(@"createDataTaskWithRequest:signpostID:activity:dataTaskCreationCompletionHandler:requestCompletionHandler:");
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) {
        WizLog(@"createDataTask selector unavailable");
        return;
    }
    IMP previous = method_getImplementation(m);
    if (previous != (IMP)WizHookCreateTask) {
        wiz_orig_create_task = (WizCreateTaskIMP)previous;
        method_setImplementation(m, (IMP)WizHookCreateTask);
        WizLog(@"AMSURLSession completion hook installed");
    }
}

__attribute__((constructor)) static void WizMain(void) {
    @autoreleasepool {
        NSString *process = NSProcessInfo.processInfo.processName.lowercaseString;
        if ([process containsString:@"appstore"] ||
            [process containsString:@"appstored"] ||
            [process containsString:@"itunesstored"]) {
            WizInstallAMSFilter();
            WizLog(@"wizard-error diagnostic loaded in %@", process);
        }
    }
}
