// coreui_dump: load every asset of an Assets.car through Apple's CoreUI and dump what the OS
// would actually hand to an app (pixels, colours, data, slicing), so two catalogs compiled from
// the same .xcassets can be compared asset by asset.
//
// TEST TOOL ONLY. It drives the private CoreUI framework (CUICatalog) through the Objective-C
// runtime; it is never linked into XCLoom itself.
//
// Usage: coreui_dump <Assets.car> <out-dir> [name ...]
//   Writes <out-dir>/coreui.json and one raw RGBA8 premultiplied sRGB buffer per rendered image
//   (<out-dir>/px/<probe-id>.rgba) plus a PNG copy for humans (<out-dir>/png/<probe-id>.png).
//   Without names, every name CoreUI enumerates is probed; extra names (from the other side of
//   the comparison) are probed too so silently dropped assets show up as "missing".
#import <CommonCrypto/CommonDigest.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <ImageIO/ImageIO.h>
#import <objc/message.h>
#import <objc/runtime.h>

typedef struct { double top, left, bottom, right; } DiffEdgeInsets;

// Declare CUICatalog's init selector so ARC sees the `init` method-family ownership contract
// (consumes `self` and returns a +1 object). Casting `objc_msgSend` for an `init` method under
// `-fobjc-arc` causes ARC to emit an extra `objc_release` on the already-consumed `[alloc]`
// temporary, crashing with SIGSEGV whenever `initWithURL:error:` fails and releases `self`.
@protocol XCLoomCUICatalogInit <NSObject>
- (instancetype)initWithURL:(NSURL *)url error:(NSError **)error;
@end

static NSString *hexdigest(const void *bytes, size_t len) {
    unsigned char md[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(bytes, (CC_LONG)len, md);
    NSMutableString *s = [NSMutableString stringWithCapacity:64];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [s appendFormat:@"%02x", md[i]];
    return s;
}

static NSString *safeId(NSString *s) {
    NSMutableString *o = [NSMutableString string];
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar c = [s characterAtIndex:i];
        BOOL ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '.' || c == '-' || c == '_';
        unichar outc = ok ? c : (unichar)'_';
        [o appendFormat:@"%C", outc];
    }
    return o;
}

// Render a CGImage into 8-bit premultiplied RGBA in sRGB; write raw + PNG; return a description.
static NSDictionary *renderImage(CGImageRef img, NSString *outDir, NSString *probeId) {
    if (!img) return nil;
    size_t w = CGImageGetWidth(img), h = CGImageGetHeight(img);
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    d[@"width"] = @(w);
    d[@"height"] = @(h);
    d[@"bits_per_component"] = @(CGImageGetBitsPerComponent(img));
    CGColorSpaceRef src = CGImageGetColorSpace(img);
    CFStringRef srcName = src ? CGColorSpaceCopyName(src) : NULL;
    d[@"colorspace"] = srcName ? (__bridge_transfer NSString *)srcName : @"(unnamed)";
    if (w == 0 || h == 0 || w * h > 64u * 1024u * 1024u) {
        d[@"render_error"] = @"degenerate or oversized image";
        return d;
    }
    CGColorSpaceRef srgb = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    NSMutableData *buf = [NSMutableData dataWithLength:w * h * 4];
    CGContextRef ctx = CGBitmapContextCreate(buf.mutableBytes, w, h, 8, w * 4, srgb,
                                             kCGImageAlphaPremultipliedLast | kCGBitmapByteOrderDefault);
    CGColorSpaceRelease(srgb);
    if (!ctx) {
        d[@"render_error"] = @"CGBitmapContextCreate failed";
        return d;
    }
    CGContextSetBlendMode(ctx, kCGBlendModeCopy);
    CGContextDrawImage(ctx, CGRectMake(0, 0, w, h), img);
    CGContextRelease(ctx);
    d[@"pixel_sha256"] = hexdigest(buf.bytes, buf.length);
    NSString *pxPath = [[outDir stringByAppendingPathComponent:@"px"]
        stringByAppendingPathComponent:[probeId stringByAppendingString:@".rgba"]];
    [buf writeToFile:pxPath atomically:NO];
    d[@"pixels"] = [@"px" stringByAppendingPathComponent:[probeId stringByAppendingString:@".rgba"]];
    NSString *pngPath = [[outDir stringByAppendingPathComponent:@"png"]
        stringByAppendingPathComponent:[probeId stringByAppendingString:@".png"]];
    CGImageDestinationRef dest = CGImageDestinationCreateWithURL(
        (__bridge CFURLRef)[NSURL fileURLWithPath:pngPath], CFSTR("public.png"), 1, NULL);
    if (dest) {
        CGImageDestinationAddImage(dest, img, NULL);
        CGImageDestinationFinalize(dest);
        CFRelease(dest);
    }
    return d;
}

static id send_id(id obj, SEL sel) {
    if (!obj || ![obj respondsToSelector:sel]) return nil;
    return ((id (*)(id, SEL))objc_msgSend)(obj, sel);
}

static const void *send_cf(id obj, SEL sel) {
    if (!obj || ![obj respondsToSelector:sel]) return NULL;
    return ((const void *(*)(id, SEL))objc_msgSend)(obj, sel);
}

static NSDictionary *describeColor(CGColorRef c) {
    if (!c) return nil;
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    CGColorSpaceRef cs = CGColorGetColorSpace(c);
    CFStringRef n = cs ? CGColorSpaceCopyName(cs) : NULL;
    d[@"colorspace"] = n ? (__bridge_transfer NSString *)n : @"(unnamed)";
    NSMutableArray *comps = [NSMutableArray array];
    const CGFloat *cc = CGColorGetComponents(c);
    for (size_t i = 0; i < CGColorGetNumberOfComponents(c); i++)
        [comps addObject:@(round(cc[i] * 10000.0) / 10000.0)];
    d[@"components"] = comps;
    // Also express it in sRGB so two different but equivalent encodings compare equal.
    CGColorSpaceRef srgb = CGColorSpaceCreateWithName(kCGColorSpaceExtendedSRGB);
    CGColorRef conv = CGColorCreateCopyByMatchingToColorSpace(srgb, kCGRenderingIntentDefault, c, NULL);
    if (conv) {
        NSMutableArray *sc = [NSMutableArray array];
        const CGFloat *k = CGColorGetComponents(conv);
        for (size_t i = 0; i < CGColorGetNumberOfComponents(conv); i++)
            [sc addObject:@(round(k[i] * 1000.0) / 1000.0)];
        d[@"extended_srgb"] = sc;
        CGColorRelease(conv);
    }
    CGColorSpaceRelease(srgb);
    return d;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 3) {
            fprintf(stderr, "usage: coreui_dump <Assets.car> <out-dir> [extra-name ...]\n");
            return 2;
        }
        NSFileManager *fm = [NSFileManager defaultManager];
        if (argc == 4 && strcmp(argv[1], "--image") == 0) {
            // Loose-file mode: decode any ImageIO image (e.g. an AppIcon PNG) the same way.
            NSString *outDir = [NSString stringWithUTF8String:argv[3]];
            [fm createDirectoryAtPath:[outDir stringByAppendingPathComponent:@"px"]
                withIntermediateDirectories:YES attributes:nil error:nil];
            [fm createDirectoryAtPath:[outDir stringByAppendingPathComponent:@"png"]
                withIntermediateDirectories:YES attributes:nil error:nil];
            NSURL *u = [NSURL fileURLWithPath:[NSString stringWithUTF8String:argv[2]]];
            CGImageSourceRef src = CGImageSourceCreateWithURL((__bridge CFURLRef)u, NULL);
            CGImageRef img = src ? CGImageSourceCreateImageAtIndex(src, 0, NULL) : NULL;
            NSDictionary *r = renderImage(img, outDir, safeId(u.lastPathComponent));
            if (img) CGImageRelease(img);
            if (src) CFRelease(src);
            NSData *j = [NSJSONSerialization dataWithJSONObject:(r ?: @{ @"render_error" : @"undecodable" })
                                                        options:NSJSONWritingSortedKeys
                                                          error:nil];
            fwrite(j.bytes, 1, j.length, stdout);
            fputc('\n', stdout);
            return 0;
        }
        NSString *carPath = [NSString stringWithUTF8String:argv[1]];
        NSString *outDir = [NSString stringWithUTF8String:argv[2]];
        [fm createDirectoryAtPath:[outDir stringByAppendingPathComponent:@"px"]
            withIntermediateDirectories:YES attributes:nil error:nil];
        [fm createDirectoryAtPath:[outDir stringByAppendingPathComponent:@"png"]
            withIntermediateDirectories:YES attributes:nil error:nil];
        NSMutableDictionary *report = [NSMutableDictionary dictionary];
        report[@"car"] = carPath;

        BOOL isDir = NO;
        NSDictionary *attrs = [fm attributesOfItemAtPath:carPath error:nil];
        if (![fm fileExistsAtPath:carPath isDirectory:&isDir] || isDir || [attrs fileSize] == 0) {
            report[@"load_error"] = @"missing, directory, or empty Assets.car";
            NSData *j = [NSJSONSerialization dataWithJSONObject:report
                                                        options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys
                                                          error:nil];
            [j writeToFile:[outDir stringByAppendingPathComponent:@"coreui.json"] atomically:YES];
            return 0;
        }

        NSBundle *coreUI = [NSBundle bundleWithPath:@"/System/Library/PrivateFrameworks/CoreUI.framework"];
        if (![coreUI load]) {
            fprintf(stderr, "ERROR cannot load CoreUI.framework\n");
            return 3;
        }
        Class CUICatalog = NSClassFromString(@"CUICatalog");
        NSError *err = nil;
        id catalog = nil;
        if (!CUICatalog) {
            err = [NSError errorWithDomain:@"XCLoomCoreUIDump"
                                      code:1
                                  userInfo:@{NSLocalizedDescriptionKey : @"CUICatalog class not found"}];
        } else {
            @try {
                id<XCLoomCUICatalogInit> allocated = [CUICatalog alloc];
                if ([allocated respondsToSelector:@selector(initWithURL:error:)]) {
                    catalog = [allocated initWithURL:[NSURL fileURLWithPath:carPath] error:&err];
                } else {
                    err = [NSError errorWithDomain:@"XCLoomCoreUIDump"
                                              code:2
                                          userInfo:@{NSLocalizedDescriptionKey : @"CUICatalog missing initWithURL:error:"}];
                }
            } @catch (NSException *ex) {
                err = [NSError errorWithDomain:@"XCLoomCoreUIDump"
                                          code:3
                                      userInfo:@{
                                          NSLocalizedDescriptionKey :
                                              [NSString stringWithFormat:@"NSException in CUICatalog init: %@ (%@)",
                                                                         ex.name, ex.reason ?: @""]
                                      }];
                catalog = nil;
            }
        }
        if (!catalog) {
            report[@"load_error"] = err ? err.description : @"initWithURL:error: returned nil";
            NSData *j = [NSJSONSerialization dataWithJSONObject:report
                                                        options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys
                                                          error:nil];
            [j writeToFile:[outDir stringByAppendingPathComponent:@"coreui.json"] atomically:YES];
            return 0;
        }

        // Enumerate every named lookup CoreUI sees.
        NSMutableDictionary<NSString *, NSMutableSet *> *classesByName = [NSMutableDictionary dictionary];
        void (^enumBlock)(id) = ^(id lookup) {
            NSString *n = send_id(lookup, NSSelectorFromString(@"name"));
            if (!n) return;
            if (!classesByName[n]) classesByName[n] = [NSMutableSet set];
            [classesByName[n] addObject:NSStringFromClass([lookup class])];
        };
        SEL enumSel = NSSelectorFromString(@"enumerateNamedLookupsUsingBlock:");
        @try {
            if ([catalog respondsToSelector:enumSel])
                ((void (*)(id, SEL, id))objc_msgSend)(catalog, enumSel, enumBlock);
        } @catch (NSException *ex) {
            report[@"enumerate_error"] =
                [NSString stringWithFormat:@"NSException in enumerateNamedLookupsUsingBlock: %@ (%@)",
                                           ex.name, ex.reason ?: @""];
        }
        NSMutableDictionary *enumerated = [NSMutableDictionary dictionary];
        for (NSString *n in classesByName)
            enumerated[n] = [[classesByName[n] allObjects] sortedArrayUsingSelector:@selector(compare:)];
        report[@"enumerated"] = enumerated;
        NSArray *imageNames = send_id(catalog, NSSelectorFromString(@"allImageNames")) ?: @[];
        report[@"all_image_names"] = [imageNames sortedArrayUsingSelector:@selector(compare:)];

        NSMutableOrderedSet *names = [NSMutableOrderedSet orderedSet];
        for (NSString *n in [[classesByName allKeys] sortedArrayUsingSelector:@selector(compare:)])
            if (![n hasPrefix:@"ZZZZPackedAsset"]) [names addObject:n];
        for (int i = 3; i < argc; i++) [names addObject:[NSString stringWithUTF8String:argv[i]]];

        NSArray *appearances = @[ @"UIAppearanceAny", @"UIAppearanceDark", @"ISAppearanceTintable" ];
        NSArray *locales = @[ [NSNull null], @"en", @"zh-Hans" ];
        NSArray *scales = @[ @1.0, @2.0, @3.0 ];
        NSMutableDictionary *probes = [NSMutableDictionary dictionary];

        SEL imgSel = NSSelectorFromString(
            @"imageWithName:scaleFactor:deviceIdiom:deviceSubtype:displayGamut:layoutDirection:"
            @"sizeClassHorizontal:sizeClassVertical:appearanceName:locale:");
        SEL vecSel = NSSelectorFromString(
            @"namedVectorImageWithName:scaleFactor:displayGamut:layoutDirection:appearanceName:locale:");
        SEL glyphSel = NSSelectorFromString(
            @"namedVectorGlyphWithName:scaleFactor:deviceIdiom:layoutDirection:glyphSize:glyphWeight:"
            @"glyphPointSize:appearanceName:");
        SEL colorSel = NSSelectorFromString(@"colorWithName:displayGamut:deviceIdiom:appearanceName:");
        SEL dataSel = NSSelectorFromString(@"dataWithName:");
        SEL iconSel = NSSelectorFromString(
            @"iconImageWithName:scaleFactor:deviceIdiom:deviceSubtype:displayGamut:layoutDirection:"
            @"sizeClassHorizontal:sizeClassVertical:desiredSize:appearanceName:");

        for (NSString *name in names) {
            @try {
            NSString *base = safeId(name);
            for (NSString *app in appearances) {
                // The tinted appearance only exists for app icons; probing it elsewhere just
                // measures CoreUI's fallback policy, not the catalog.
                BOOL tintOnly = [app isEqualToString:@"ISAppearanceTintable"];
                for (NSNumber *scaleN in (tintOnly ? @[] : scales)) {
                    double scale = scaleN.doubleValue;
                    for (id loc in locales) {
                        NSString *locS = (loc == [NSNull null]) ? nil : loc;
                        NSLocale *locObj = locS ? [NSLocale localeWithLocaleIdentifier:locS] : nil;
                        NSString *pid = [NSString stringWithFormat:@"image.%@.%@.%gx.%@", base, app, scale,
                                                                   locS ?: @"default"];
                        id ni = ((id (*)(id, SEL, id, double, long, unsigned long, long, long, long, long, id,
                                         id))objc_msgSend)(catalog, imgSel, name, scale, 1L, 0UL, 0L, 0L, 0L, 0L,
                                                           app, locObj);
                        if (!ni) continue;
                        NSMutableDictionary *p = [NSMutableDictionary dictionary];
                        p[@"kind"] = @"image";
                        p[@"class"] = NSStringFromClass([ni class]);
                        CGImageRef cg = (CGImageRef)send_cf(ni, NSSelectorFromString(@"image"));
                        NSDictionary *r = renderImage(cg, outDir, pid);
                        if (r) [p addEntriesFromDictionary:r];
                        else p[@"render_error"] = @"CUINamedImage.image returned NULL";
                        if ([ni respondsToSelector:NSSelectorFromString(@"resizingMode")])
                            p[@"resizing_mode"] = @(((long (*)(id, SEL))objc_msgSend)(ni, NSSelectorFromString(@"resizingMode")));
                        if ([ni respondsToSelector:NSSelectorFromString(@"imageType")])
                            p[@"image_type"] = @(((long (*)(id, SEL))objc_msgSend)(ni, NSSelectorFromString(@"imageType")));
                        if ([ni respondsToSelector:NSSelectorFromString(@"isVectorBased")])
                            p[@"vector_based"] = @(((BOOL (*)(id, SEL))objc_msgSend)(ni, NSSelectorFromString(@"isVectorBased")));
                        if ([ni respondsToSelector:NSSelectorFromString(@"edgeInsets")]) {
                            DiffEdgeInsets e = ((DiffEdgeInsets (*)(id, SEL))objc_msgSend)(ni, NSSelectorFromString(@"edgeInsets"));
                            p[@"edge_insets"] = @[ @(e.top), @(e.left), @(e.bottom), @(e.right) ];
                        }
                        if ([ni respondsToSelector:NSSelectorFromString(@"scale")])
                            p[@"scale"] = @(((double (*)(id, SEL))objc_msgSend)(ni, NSSelectorFromString(@"scale")));
                        probes[pid] = p;
                    }
                    // Vector (PDF/SVG) lookups, rasterised at the natural point size.
                    NSString *vid = [NSString stringWithFormat:@"vector.%@.%@.%gx", base, app, scale];
                    id nv = ((id (*)(id, SEL, id, double, long, long, id, id))objc_msgSend)(
                        catalog, vecSel, name, scale, 0L, 0L, app, nil);
                    if (nv) {
                        NSMutableDictionary *p = [NSMutableDictionary dictionary];
                        p[@"kind"] = @"vector";
                        p[@"class"] = NSStringFromClass([nv class]);
                        CGSize sz = CGSizeMake(40, 30);
                        CGPDFDocumentRef pdf = (CGPDFDocumentRef)send_cf(nv, NSSelectorFromString(@"pdfDocument"));
                        if (pdf && CGPDFDocumentGetNumberOfPages(pdf) > 0) {
                            CGRect box = CGPDFPageGetBoxRect(CGPDFDocumentGetPage(pdf, 1), kCGPDFMediaBox);
                            sz = box.size;
                            p[@"pdf_media_box"] = @[ @(box.size.width), @(box.size.height) ];
                        }
                        CGImageRef cg = ((CGImageRef (*)(id, SEL, double, CGSize))objc_msgSend)(
                            nv, NSSelectorFromString(@"rasterizeImageUsingScaleFactor:forTargetSize:"), scale, sz);
                        NSDictionary *r = renderImage(cg, outDir, vid);
                        if (r) [p addEntriesFromDictionary:r];
                        else p[@"render_error"] = @"rasterizeImageUsingScaleFactor returned NULL";
                        probes[vid] = p;
                    }
                    // Symbol glyph lookups (medium size, regular weight, 17pt).
                    NSString *gid = [NSString stringWithFormat:@"glyph.%@.%@.%gx", base, app, scale];
                    id ng = ((id (*)(id, SEL, id, double, long, long, long, long, double, id))objc_msgSend)(
                        catalog, glyphSel, name, scale, 1L, 0L, 2L, 4L, 17.0, app);
                    if (ng) {
                        NSMutableDictionary *p = [NSMutableDictionary dictionary];
                        p[@"kind"] = @"glyph";
                        p[@"class"] = NSStringFromClass([ng class]);
                        CGImageRef cg = (CGImageRef)send_cf(ng, NSSelectorFromString(@"image"));
                        NSDictionary *r = renderImage(cg, outDir, gid);
                        if (r) [p addEntriesFromDictionary:r];
                        else p[@"render_error"] = @"CUINamedVectorGlyph.image returned NULL";
                        probes[gid] = p;
                    }
                }
                // Icons at the sizes iOS asks for (home screen @2x/@3x, App Store 1024).
                NSArray *iconSizes = @[ @[ @60, @2 ], @[ @60, @3 ], @[ @1024, @1 ] ];
                for (NSArray *is in iconSizes) {
                    double pt = [is[0] doubleValue], sc = [is[1] doubleValue];
                    NSString *iid = [NSString stringWithFormat:@"icon.%@.%@.%gpt@%gx", base, app, pt, sc];
                    id ic = ((id (*)(id, SEL, id, double, long, unsigned long, long, long, long, long, CGSize,
                                     id))objc_msgSend)(catalog, iconSel, name, sc, 1L, 0UL, 0L, 0L, 0L, 0L,
                                                       CGSizeMake(pt, pt), app);
                    if (!ic) continue;
                    NSMutableDictionary *p = [NSMutableDictionary dictionary];
                    p[@"kind"] = @"icon";
                    p[@"class"] = NSStringFromClass([ic class]);
                    CGImageRef cg = (CGImageRef)send_cf(ic, NSSelectorFromString(@"image"));
                    NSDictionary *r = renderImage(cg, outDir, iid);
                    if (r) [p addEntriesFromDictionary:r];
                    else p[@"render_error"] = @"icon image returned NULL";
                    probes[iid] = p;
                }
                for (NSNumber *gamut in (tintOnly ? @[] : @[ @0, @1 ])) {
                    NSString *cid = [NSString stringWithFormat:@"color.%@.%@.gamut%@", base, app, gamut];
                    id nc = ((id (*)(id, SEL, id, long, long, id))objc_msgSend)(
                        catalog, colorSel, name, gamut.longValue, 1L, app);
                    if (!nc) continue;
                    CGColorRef c = (CGColorRef)send_cf(nc, NSSelectorFromString(@"cgColor"));
                    NSMutableDictionary *p = [NSMutableDictionary dictionary];
                    p[@"kind"] = @"color";
                    NSDictionary *cd = describeColor(c);
                    if (cd) [p addEntriesFromDictionary:cd];
                    else p[@"render_error"] = @"cgColor returned NULL";
                    probes[cid] = p;
                }
            }
            id nd = ((id (*)(id, SEL, id))objc_msgSend)(catalog, dataSel, name);
            if (nd) {
                NSData *data = send_id(nd, NSSelectorFromString(@"data"));
                NSMutableDictionary *p = [NSMutableDictionary dictionary];
                p[@"kind"] = @"data";
                p[@"length"] = @(data.length);
                p[@"sha256"] = data ? hexdigest(data.bytes, data.length) : @"(nil)";
                probes[[NSString stringWithFormat:@"data.%@", base]] = p;
            }
            } @catch (NSException *ex) {
                probes[[NSString stringWithFormat:@"error.%@", safeId(name)]] = @{
                    @"kind" : @"error",
                    @"probe_error" : [NSString stringWithFormat:@"NSException: %@ (%@)", ex.name, ex.reason ?: @""]
                };
            }
        }
        report[@"probes"] = probes;
        report[@"probed_names"] = [names array];
        NSError *jerr = nil;
        NSData *j = [NSJSONSerialization dataWithJSONObject:report
                                                    options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys
                                                      error:&jerr];
        if (!j) {
            fprintf(stderr, "ERROR json: %s\n", jerr.description.UTF8String);
            return 4;
        }
        [j writeToFile:[outDir stringByAppendingPathComponent:@"coreui.json"] atomically:YES];
    }
    return 0;
}
