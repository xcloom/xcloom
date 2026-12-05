use super::*;

fn jpeg(len: usize) -> Vec<u8> {
    let mut b = vec![0xFF, 0xD8, 0xFF, 0xE0];
    b.resize(len.max(4), 7);
    b
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

#[test]
fn hit_elements_are_cleaned_cut_and_capped() {
    let raw = json!([
        {"label": " New\u{0}Orders\u{7}\n", "value": "3", "traits": ["button", "bogus", "header"],
         "frame": {"x": 0.05, "y": 0.29, "width": 0.9, "height": 0.08}, "view_type": "UILabel"},
        {"identifier": "", "label": "   ", "traits": ["button"]},
        "not an object",
        {"source_tag": "App/Truck.swift:4", "frame": {"x": "a", "y": 0, "width": 1, "height": 1}},
        {"label": "x".repeat(400)},
        {"label": "e"}, {"label": "f"}, {"label": "g"}, {"label": "h"}
    ]);
    let got = clean_hit_elements(Some(&raw));
    assert_eq!(got.len(), MAX_HIT_ELEMENTS);
    assert_eq!(
        got[0],
        json!({"label": "NewOrders", "value": "3", "traits": ["button", "header"],
               "frame": {"x": 0.05, "y": 0.29, "width": 0.9, "height": 0.08}, "view_type": "UILabel"})
    );
    // An element with nothing to say is dropped; a malformed frame is dropped, not the element.
    assert_eq!(
        got[1],
        json!({"source_tag": "App/Truck.swift:4", "traits": []})
    );
    assert_eq!(got[2]["label"].as_str().unwrap().chars().count(), 240);
    assert_eq!(best_hit_label(&got).as_deref(), Some("NewOrders"));
    assert_eq!(best_hit_label(&got[1..2]), None, "a tag alone is no label");
    assert!(clean_hit_elements(None).is_empty());
    assert!(clean_hit_elements(Some(&json!({"label": "x"}))).is_empty());
    // Multi-byte text is cut by characters.
    let wide = json!([{ "label": "\u{7ed3}".repeat(300) }]);
    assert_eq!(
        clean_hit_elements(Some(&wide))[0]["label"]
            .as_str()
            .unwrap()
            .chars()
            .count(),
        240
    );
}

#[test]
fn single_screenshot_is_a_jpeg_within_its_limit() {
    let ok = jpeg(2048);
    let got = single_screenshot(&obj(json!({"screenshot_jpeg_b64": BASE64_STD.encode(&ok)})));
    assert_eq!(got.unwrap(), Some(ok));
    assert_eq!(single_screenshot(&obj(json!({}))).unwrap(), None);
    assert_eq!(
        single_screenshot(&obj(json!({"screenshot_jpeg_b64": null}))).unwrap(),
        None
    );
    for (name, v, needle) in [
        (
            "png",
            json!(BASE64_STD.encode(b"\x89PNG\r\n\x1a\n....")),
            "not a JPEG",
        ),
        ("not base64", json!("@@@"), "not valid base64"),
        ("not a string", json!(5), "not a base64 string"),
        (
            "too big",
            json!(BASE64_STD.encode(jpeg(MAX_PIN_SCREENSHOT_BYTES + 1))),
            "exceeds",
        ),
    ] {
        let err = single_screenshot(&obj(json!({ "screenshot_jpeg_b64": v }))).unwrap_err();
        assert!(format!("{err:#}").contains(needle), "{name}: {err:#}");
    }
    assert!(
        single_screenshot(&obj(
            json!({"screenshot_jpeg_b64": BASE64_STD.encode(jpeg(MAX_PIN_SCREENSHOT_BYTES))})
        ))
        .is_ok(),
        "exactly the limit is accepted"
    );
}

#[test]
fn batch_screenshots_name_each_comment_once_within_the_total() {
    let shot = |route: &str, indices: Value, len: usize| json!({"route": route, "indices": indices, "jpeg_b64": BASE64_STD.encode(jpeg(len))});
    let got = batch_screenshots(
        &obj(json!({"screenshots": [shot("/a", json!([1, 3]), 100), shot("/b", json!([2]), 200)]})),
        3,
    )
    .unwrap();
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].indices, [1, 3]);
    assert_eq!(got[1].jpeg.len(), 200);
    assert!(batch_screenshots(&obj(json!({})), 3).unwrap().is_empty());

    for (name, shots, needle) in [
        (
            "index 0",
            json!([shot("/a", json!([0]), 10)]),
            "out of range",
        ),
        (
            "index past count",
            json!([shot("/a", json!([4]), 10)]),
            "out of range",
        ),
        (
            "index twice",
            json!([shot("/a", json!([1]), 10), shot("/b", json!([1]), 10)]),
            "twice",
        ),
        (
            "no indices",
            json!([shot("/a", json!([]), 10)]),
            "no `indices`",
        ),
        (
            "more shots than comments",
            json!([
                shot("/a", json!([1]), 10),
                shot("/b", json!([2]), 10),
                shot("/c", json!([3]), 10),
                shot("/d", json!([3]), 10)
            ]),
            "4 screenshots for 3",
        ),
        (
            "bad magic",
            json!([{"indices": [1], "jpeg_b64": BASE64_STD.encode(b"GIF89a......")}]),
            "not a JPEG",
        ),
        ("not an array", json!({"indices": [1]}), "not an array"),
    ] {
        let err = batch_screenshots(&obj(json!({ "screenshots": shots })), 3).unwrap_err();
        assert!(format!("{err:#}").contains(needle), "{name}: {err:#}");
    }

    // Four full-size images are exactly the total; a fifth goes over it.
    let full = |i: usize| shot("/p", json!([i]), MAX_PIN_SCREENSHOT_BYTES);
    let four: Vec<Value> = (1..=4).map(full).collect();
    assert!(batch_screenshots(&obj(json!({ "screenshots": four })), 5).is_ok());
    let five: Vec<Value> = (1..=5).map(full).collect();
    let err = batch_screenshots(&obj(json!({ "screenshots": five })), 5).unwrap_err();
    assert!(format!("{err:#}").contains("through 5) exceed"), "{err:#}");
}
