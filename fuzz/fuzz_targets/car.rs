//! `Assets.car` / BOMStore parsing: `xcloom_car::BomReader` (vars + B+tree walk),
//! `inspect_car_bytes_with_budget`, and the `xcloom-xray` CAR summarizer.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xcloom_car::BomReader;

fuzz_target!(|data: &[u8]| {
    if let Ok(bom) = BomReader::parse(data) {
        let names: Vec<String> = bom.var_names().take(16).map(str::to_string).collect();
        for n in &names {
            let _ = bom.var_bytes(n);
            let _ = bom.read_tree(n);
        }
        for i in 0..8 {
            let _ = bom.block_bytes(i);
        }
    }
    let _ = xcloom_car::inspect::inspect_car_bytes_with_budget(data, 8 << 20);
    let _ = xcloom_xray::car::parse_assets_car(data, 8);
});
