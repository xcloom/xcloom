//! Deterministic virtual peripherals (audio, camera, GPS, StoreKit, network chaos) for sandboxed Apple apps.

mod compile;
mod controller;
mod runtime_sources;
mod wav;

pub use compile::{
    assert_zero_tcc_media_symbols, compile_virtual_peripherals_dylib,
    compile_virtual_peripherals_dylib_for_platform, inspect_undefined_symbols_nm,
    validate_virtual_peripherals_platform, CompiledVirtualPeripherals,
};
pub use controller::{
    StoreKitSimState, VirtualLocation, VirtualNetworkChaosConfig, VirtualPeripheralConfig,
    VirtualPeripheralController, VirtualPeripheralStoreKitConfig,
};
pub use runtime_sources::{
    virtual_peripherals_ios_simulator_objc_source, virtual_peripherals_standalone_c_source,
    XCLOOM_VIRTUAL_PERIPHERALS_C, XCLOOM_VIRTUAL_PERIPHERALS_H,
    XCLOOM_VIRTUAL_PERIPHERALS_IOS_SIMULATOR_OBJC,
};
pub use wav::{decode_wav_pcm16, encode_wav_pcm16, generate_sine_wave_pcm16, WavPcm16};

/// Environment variable pointing virtual peripheral clients at the isolated sandbox control dir.
pub const VP_ENV_DIR: &str = "XCLOOM_VP_DIR";
/// Environment variable pointing virtual peripheral clients at a JSON peripheral config file.
pub const VP_CONFIG_ENV: &str = "XCLOOM_VP_CONFIG";
/// Environment variable pointing virtual peripheral clients at the live `vp_init` JSONL log path.
pub const VP_LOG_ENV: &str = "XCLOOM_VP_LOG";
pub const AUDIO_WAV_FILENAME: &str = "audio.wav";
pub const CAMERA_RGBA_FILENAME: &str = "camera.rgba";
pub const LOCATION_FILENAME: &str = "location.txt";
pub const STOREKIT_FILENAME: &str = "storekit.txt";
pub const CAMERA_MAGIC: [u8; 4] = *b"XLCM";

/// Maximum WAV file size accepted by the reader (`64 MiB`).
pub const MAX_WAV_BYTES: usize = 64 * 1024 * 1024;
/// Maximum camera RGBA payload accepted (`64 MiB`).
pub const MAX_CAMERA_RGBA_BYTES: usize = 64 * 1024 * 1024;

/// Symbols whose presence in `libXCLoomVirtualPeripherals.dylib` would indicate
/// TCC-guarded hardware media or location framework linkage.
pub const FORBIDDEN_TCC_MEDIA_SYMBOLS: &[&str] = &[
    "AVCapture",
    "AudioUnit",
    "AVAudioRecorder",
    "AVAudioSession",
    "AudioQueue",
    "AudioComponent",
    "AVFoundation",
    "CoreAudio",
    "CLLocationManager",
];

#[cfg(test)]
mod tests;
