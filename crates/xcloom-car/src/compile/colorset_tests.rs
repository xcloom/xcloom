use crate::{compile_xcassets, inspect_car_bytes, CompileXcassetsOptions};
use std::fs;

#[test]
fn extended_linear_srgb_encodes_color_space_id_5() {
    let td = tempfile::tempdir().unwrap();
    let catalog = td.path().join("Assets.xcassets");
    fs::create_dir_all(&catalog).unwrap();
    fs::write(
        catalog.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    for (name, space) in [
        ("ExtSRGB", "extended-srgb"),
        ("ExtLinearSRGB", "extended-linear-srgb"),
    ] {
        let cs = catalog.join(format!("{name}.colorset"));
        fs::create_dir_all(&cs).unwrap();
        fs::write(
            cs.join("Contents.json"),
            format!(
                r#"{{"colors":[{{"idiom":"universal","color":{{"color-space":"{space}","components":{{"red":"1.250","green":"0.500","blue":"-0.100","alpha":"1.000"}}}}}}],"info":{{"author":"xcode","version":1}}}}"#
            ),
        )
        .unwrap();
    }

    let out = td.path().join("out");
    let compiled = compile_xcassets(&catalog, &out, &CompileXcassetsOptions::ios("17.0")).unwrap();
    let report = inspect_car_bytes(&compiled.car_bytes).unwrap();

    let ext = report
        .renditions
        .iter()
        .find(|r| r.name == "ExtSRGB")
        .expect("ExtSRGB rendition");
    assert_eq!(ext.color_space, "extended-srgb");

    let ext_lin = report
        .renditions
        .iter()
        .find(|r| r.name == "ExtLinearSRGB")
        .expect("ExtLinearSRGB rendition");
    assert_eq!(ext_lin.color_space, "extended-linear-srgb");
}
