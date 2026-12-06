// xcloom-ocr: reads the text drawn in a PNG with Apple's Vision framework.
//
// Usage: xcloom-ocr <image.png | -> [--languages en-US,zh-Hans]   ("-" reads the PNG from stdin)
//
// Prints one JSON object on stdout:
//   {"ok":true,"width_px":W,"height_px":H,"languages":[...],
//    "observations":[{"text":"...","confidence":0.98,"x":..,"y":..,"w":..,"h":..}]}
// Boxes are in image pixels with the origin at the top-left corner. On failure it prints
// {"ok":false,"error":"..."} and exits 1.
//
// One `VNRecognizeTextRequest` per image: accurate recognition, no minimum text height,
// language correction off (so a trailing "..." or a cut word is reported as drawn, not
// corrected into a dictionary word).

import CoreGraphics
import Foundation
import ImageIO
import Vision

func emit(_ obj: [String: Any], code: Int32) -> Never {
    if JSONSerialization.isValidJSONObject(obj),
       let data = try? JSONSerialization.data(withJSONObject: obj, options: []),
       let text = String(data: data, encoding: .utf8) {
        print(text)
        exit(code)
    } else {
        print("{\"ok\":false,\"error\":\"non-serializable OCR result\"}")
        exit(1)
    }
}

func fail(_ message: String) -> Never {
    emit(["ok": false, "error": message], code: 1)
}

var args = Array(CommandLine.arguments.dropFirst())
var languages: [String] = []
if let i = args.firstIndex(of: "--languages") {
    guard i + 1 < args.count else { fail("--languages needs a value") }
    languages = args[i + 1].split(separator: ",").map { String($0).trimmingCharacters(in: .whitespaces) }
        .filter { !$0.isEmpty }
    args.removeSubrange(i...(i + 1))
}
guard args.count == 1 else { fail("usage: xcloom-ocr <image.png | -> [--languages en-US,zh-Hans]") }

let source: CGImageSource?
if args[0] == "-" {
    let data = FileHandle.standardInput.readDataToEndOfFile()
    source = CGImageSourceCreateWithData(data as CFData, nil)
} else {
    source = CGImageSourceCreateWithURL(URL(fileURLWithPath: args[0]) as CFURL, nil)
}
guard let source, let image = CGImageSourceCreateImageAtIndex(source, 0, nil) else {
    fail("cannot read image \(args[0])")
}
let width = Double(image.width)
let height = Double(image.height)
guard width.isFinite, height.isFinite, width > 0, height > 0 else {
    fail("image has invalid dimensions")
}

let request = VNRecognizeTextRequest()
request.recognitionLevel = .accurate
request.usesLanguageCorrection = false
// Vision skips text shorter than 1/32 of the image height by default; small captions and
// footnotes on a phone screenshot are below that, and unread text cannot be checked.
request.minimumTextHeight = 0.0
if languages.isEmpty {
    request.automaticallyDetectsLanguage = true
} else {
    let supported = (try? request.supportedRecognitionLanguages()) ?? []
    let usable = languages.filter { supported.contains($0) }
    if usable.isEmpty {
        fail("none of the languages \(languages) is supported for text recognition (supported: \(supported))")
    }
    request.recognitionLanguages = usable
    languages = usable
}

let handler = VNImageRequestHandler(cgImage: image, options: [:])
do {
    try handler.perform([request])
} catch {
    fail("text recognition failed: \(error.localizedDescription)")
}

var observations: [[String: Any]] = []
for obs in request.results ?? [] {
    guard let best = obs.topCandidates(1).first else { continue }
    // Vision boxes are normalized with the origin at the bottom-left corner.
    let box = obs.boundingBox
    let conf = Double(best.confidence)
    let x = Double(box.origin.x) * width
    let y = (1.0 - Double(box.origin.y) - Double(box.size.height)) * height
    let w = Double(box.size.width) * width
    let h = Double(box.size.height) * height
    guard !box.isNull, !box.isInfinite,
          conf.isFinite, x.isFinite, y.isFinite, w.isFinite, h.isFinite else {
        continue
    }
    observations.append([
        "text": best.string,
        "confidence": conf,
        "x": x,
        "y": y,
        "w": w,
        "h": h,
    ])
}

emit([
    "ok": true,
    "width_px": width,
    "height_px": height,
    "languages": languages,
    "observations": observations,
], code: 0)
