//! Deterministic virtual peripherals, network chaos proxy, and multi-surface boards.
//!
//! Owns mock camera/audio/location/StoreKit injection dylibs, fault-injecting HTTP
//! proxy, and multi-surface scenario board composition.
//! Does not own simulator boot/leasing or code signing.
//! Depends on `xcloom-core`.

pub mod chaos_proxy;
pub mod multi_surface;
pub mod virtual_peripherals;

pub use chaos_proxy::{
    should_drop_request, ChaosProxyServer, ChaosProxyStats, NetworkProfile,
    MAX_PROXY_REQUEST_BODY_BYTES,
};
pub use multi_surface::{
    compose_multi_surface_board, crop_rgba_region, decode_bmp_to_rgba, decode_png_to_rgba,
    encode_rgba_to_bmp, encode_rgba_to_png, AppLifecycleState, BoardComposeOptions,
    BoardImageFormat, MultiSurfaceBoard, MultiSurfaceManifest, RgbaFrame, SandboxLifecycleState,
    ScenarioExecutor, ScenarioStep, ScenarioStepRecord, SurfaceCapture, SurfaceCompanionRecord,
    SurfaceFrameSet, SurfaceKind, SurfaceRect, SurfaceSlotLayout, SurfaceSlotStatus,
    SystemScenario, MAX_BOARD_PIXELS,
};
pub use virtual_peripherals::{
    assert_zero_tcc_media_symbols, compile_virtual_peripherals_dylib,
    compile_virtual_peripherals_dylib_for_platform, decode_wav_pcm16, encode_wav_pcm16,
    generate_sine_wave_pcm16, inspect_undefined_symbols_nm, validate_virtual_peripherals_platform,
    virtual_peripherals_ios_simulator_objc_source, virtual_peripherals_standalone_c_source,
    CompiledVirtualPeripherals, StoreKitSimState, VirtualLocation, VirtualNetworkChaosConfig,
    VirtualPeripheralConfig, VirtualPeripheralController, VirtualPeripheralStoreKitConfig,
    WavPcm16, AUDIO_WAV_FILENAME, CAMERA_MAGIC, CAMERA_RGBA_FILENAME, FORBIDDEN_TCC_MEDIA_SYMBOLS,
    LOCATION_FILENAME, MAX_CAMERA_RGBA_BYTES, MAX_WAV_BYTES, STOREKIT_FILENAME, VP_CONFIG_ENV,
    VP_ENV_DIR, VP_LOG_ENV, XCLOOM_VIRTUAL_PERIPHERALS_C, XCLOOM_VIRTUAL_PERIPHERALS_H,
    XCLOOM_VIRTUAL_PERIPHERALS_IOS_SIMULATOR_OBJC,
};
