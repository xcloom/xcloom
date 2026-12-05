//! Objective-C runtime FFI, Indigo HID symbol types, and `dlopen` loading of CoreSimulator and
//! SimulatorKit.

use super::*;

pub(super) type ObjcId = *mut c_void;

pub(super) type ObjcClass = *mut c_void;

pub(super) type ObjcSel = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(super) struct CGPoint {
    pub(super) x: f64,
    pub(super) y: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(super) struct CGSize {
    pub(super) width: f64,
    pub(super) height: f64,
}

type IndigoMouseFn = unsafe extern "C" fn(
    point0: *const CGPoint,
    point1: *const CGPoint,
    target: u32,
    event_type: usize,
    screen_size: CGSize,
    edge: u32,
) -> *mut c_void;

type IndigoKeyboardFn = unsafe extern "C" fn(keycode: u32, op: u32) -> *mut c_void;

type IndigoButtonFn = unsafe extern "C" fn(key_code: u32, op: u32, target: u32) -> *mut c_void;

type IndigoArbitraryFn =
    unsafe extern "C" fn(target: u32, usage_page: u32, usage_code: u32, op: u32) -> *mut c_void;

type XpcEndpointCreateMachPort4SimFn =
    unsafe extern "C" fn(port: u32, flags: *mut c_void, zero: u64) -> XpcObject;

type XpcConnectionCreateFromEndpointFn = unsafe extern "C" fn(endpoint: XpcObject) -> XpcObject;

type XpcConnectionEnableSim2Host4SimFn = unsafe extern "C" fn(conn: XpcObject);

unsafe extern "C" {
    pub(super) fn xcloom_sim_query_boot_token(
        canonical_udid_cstr: *const c_char,
        dev_dir_cstr: *const c_char,
        out_token: *mut c_char,
        out_token_cap: usize,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> i32;

    pub(super) fn xcloom_xpc_attach_error_watcher(raw_conn: XpcObject) -> *mut c_void;
    pub(super) fn xcloom_xpc_watcher_is_invalidated(raw_watcher: *mut c_void) -> i32;
    pub(super) fn xcloom_xpc_watcher_release(raw_watcher: *mut c_void);
}

#[link(name = "objc")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> ObjcClass;
    fn sel_registerName(name: *const c_char) -> ObjcSel;
    pub(super) fn objc_msgSend();
    fn objc_autoreleasePoolPush() -> *mut c_void;
    fn objc_autoreleasePoolPop(pool: *mut c_void);
}

pub(super) struct AutoreleasePoolGuard(*mut c_void);

impl AutoreleasePoolGuard {
    pub(super) fn new() -> Self {
        Self(unsafe { objc_autoreleasePoolPush() })
    }
}

impl Drop for AutoreleasePoolGuard {
    fn drop(&mut self) {
        unsafe { objc_autoreleasePoolPop(self.0) };
    }
}

pub(super) unsafe fn sel(name: &[u8]) -> ObjcSel {
    unsafe {
        debug_assert!(name.ends_with(b"\0"));
        sel_registerName(name.as_ptr().cast())
    }
}

pub(super) unsafe fn cls(name: &[u8]) -> ObjcClass {
    unsafe {
        debug_assert!(name.ends_with(b"\0"));
        objc_getClass(name.as_ptr().cast())
    }
}

pub(super) unsafe fn objc_retain(obj: ObjcId) -> ObjcId {
    unsafe {
        if obj.is_null() {
            return obj;
        }
        let f: unsafe extern "C" fn(ObjcId, ObjcSel) -> ObjcId =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, sel(b"retain\0"))
    }
}

pub(super) unsafe fn objc_release(obj: ObjcId) {
    unsafe {
        if obj.is_null() {
            return;
        }
        let f: unsafe extern "C" fn(ObjcId, ObjcSel) =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, sel(b"release\0"))
    }
}

pub(super) unsafe fn nsstring_from_str(s: &str) -> Option<ObjcId> {
    unsafe {
        let cstr = CString::new(s).ok()?;
        let ns_cls = cls(b"NSString\0");
        if ns_cls.is_null() {
            return None;
        }
        let f: unsafe extern "C" fn(ObjcClass, ObjcSel, *const c_char) -> ObjcId =
            std::mem::transmute(objc_msgSend as *const c_void);
        let obj = f(ns_cls, sel(b"stringWithUTF8String:\0"), cstr.as_ptr());
        (!obj.is_null()).then_some(obj)
    }
}

pub(super) unsafe fn string_from_nsstring(ns: ObjcId) -> Option<String> {
    unsafe {
        if ns.is_null() {
            return None;
        }
        let f: unsafe extern "C" fn(ObjcId, ObjcSel) -> *const c_char =
            std::mem::transmute(objc_msgSend as *const c_void);
        let ptr = f(ns, sel(b"UTF8String\0"));
        if ptr.is_null() {
            return None;
        }
        Some(CStr::from_ptr(ptr).to_string_lossy().into_owned())
    }
}

pub(super) unsafe fn nserror_description(err: ObjcId) -> String {
    unsafe {
        if err.is_null() {
            return "unknown error".to_string();
        }
        let f: unsafe extern "C" fn(ObjcId, ObjcSel) -> ObjcId =
            std::mem::transmute(objc_msgSend as *const c_void);
        let desc = f(err, sel(b"localizedDescription\0"));
        string_from_nsstring(desc).unwrap_or_else(|| "unknown error".to_string())
    }
}

fn resolve_developer_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("DEVELOPER_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() && PathBuf::from(trimmed).is_dir() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(out) = Command::new("/usr/bin/xcode-select").arg("-p").output()
        && out.status.success()
    {
        let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if p.is_dir() {
            return p;
        }
    }
    PathBuf::from("/Applications/Xcode.app/Contents/Developer")
}

pub(super) struct DtuXpcFns {
    pub(super) endpoint_create_4sim: XpcEndpointCreateMachPort4SimFn,
    pub(super) conn_create_from_endpoint: XpcConnectionCreateFromEndpointFn,
    pub(super) conn_enable_sim2host_4sim: XpcConnectionEnableSim2Host4SimFn,
}

pub(super) struct LoadedFrameworks {
    pub(super) dev_dir: String,
    pub(super) sim_service_ctx_cls: ObjcClass,
    pub(super) hid_client_cls: Option<ObjcClass>,
    pub(super) indigo_mouse: Option<IndigoMouseFn>,
    pub(super) indigo_keyboard: Option<IndigoKeyboardFn>,
    pub(super) indigo_button: Option<IndigoButtonFn>,
    pub(super) indigo_arbitrary: Option<IndigoArbitraryFn>,
    pub(super) dtu_xpc: Option<DtuXpcFns>,
}

// SAFETY: Objective-C Class pointers and dlsym function pointers are process-lifetime constants.
unsafe impl Send for LoadedFrameworks {}

unsafe impl Sync for LoadedFrameworks {}

static FRAMEWORKS: OnceLock<std::result::Result<LoadedFrameworks, String>> = OnceLock::new();

pub(super) fn core_simulator_framework_candidates(dev_dir_path: &Path) -> Vec<PathBuf> {
    vec![
        dev_dir_path.join("Library/PrivateFrameworks/CoreSimulator.framework/CoreSimulator"),
        PathBuf::from("/Library/Developer/PrivateFrameworks/CoreSimulator.framework/CoreSimulator"),
    ]
}

pub(super) fn simulator_kit_framework_candidates(dev_dir_path: &Path) -> Vec<PathBuf> {
    let mut sk_candidates =
        vec![dev_dir_path.join("Library/PrivateFrameworks/SimulatorKit.framework/SimulatorKit")];
    if let Some(contents_dir) = dev_dir_path.parent() {
        sk_candidates
            .push(contents_dir.join("SharedFrameworks/SimulatorKit.framework/SimulatorKit"));
    }
    sk_candidates.push(PathBuf::from(
        "/Applications/Xcode.app/Contents/Developer/Library/PrivateFrameworks/SimulatorKit.framework/SimulatorKit",
    ));
    sk_candidates.push(PathBuf::from(
        "/Applications/Xcode.app/Contents/SharedFrameworks/SimulatorKit.framework/SimulatorKit",
    ));
    sk_candidates
}

pub(super) fn load_frameworks() -> Result<&'static LoadedFrameworks> {
    let res = FRAMEWORKS.get_or_init(|| unsafe {
        let dev_dir_path = resolve_developer_dir();
        let dev_dir = dev_dir_path.to_string_lossy().into_owned();

        // Probe `$DEVELOPER_DIR/Library/PrivateFrameworks` FIRST before global system paths.
        let mut cs_handle: *mut c_void = std::ptr::null_mut();
        for cand in core_simulator_framework_candidates(&dev_dir_path) {
            if !cand.is_file() {
                continue;
            }
            if let Ok(cpath) = CString::new(cand.to_string_lossy().as_bytes()) {
                let h = libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL);
                if !h.is_null() {
                    cs_handle = h;
                    break;
                }
            }
        }
        if cs_handle.is_null() && cls(b"SimServiceContext\0").is_null() {
            return Err("CoreSimulator.framework failed to load".to_string());
        }

        // Locate SimulatorKit.framework relative to active Xcode developer dir (`Library/PrivateFrameworks` first).
        let mut sk_handle: *mut c_void = std::ptr::null_mut();
        for cand in simulator_kit_framework_candidates(&dev_dir_path) {
            if !cand.is_file() {
                continue;
            }
            if let Ok(cpath) = CString::new(cand.to_string_lossy().as_bytes()) {
                let h = libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL);
                if !h.is_null() {
                    sk_handle = h;
                    break;
                }
            }
        }

        let sim_service_ctx_cls = cls(b"SimServiceContext\0");
        if sim_service_ctx_cls.is_null() {
            return Err("SimServiceContext class unavailable".to_string());
        }

        let hid_client_cls = {
            let c1 = cls(b"_TtC12SimulatorKit24SimDeviceLegacyHIDClient\0");
            if !c1.is_null() {
                Some(c1)
            } else {
                let c2 = cls(b"SimulatorKit.SimDeviceLegacyHIDClient\0");
                (!c2.is_null()).then_some(c2)
            }
        };

        let (mouse_sym, kbd_sym, btn_sym, arb_sym) = if !sk_handle.is_null() {
            (
                libc::dlsym(sk_handle, c"IndigoHIDMessageForMouseNSEvent".as_ptr()),
                libc::dlsym(sk_handle, c"IndigoHIDMessageForKeyboardArbitrary".as_ptr()),
                libc::dlsym(sk_handle, c"IndigoHIDMessageForButton".as_ptr()),
                libc::dlsym(sk_handle, c"IndigoHIDMessageForHIDArbitrary".as_ptr()),
            )
        } else {
            (
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };

        // Resolve Xcode 27 DTUHID `_4sim` XPC endpoint bridge symbols from the loaded system image.
        let ep_fn = libc::dlsym(
            libc::RTLD_DEFAULT,
            c"xpc_endpoint_create_mach_port_4sim".as_ptr(),
        );
        let conn_fn = libc::dlsym(
            libc::RTLD_DEFAULT,
            c"xpc_connection_create_from_endpoint".as_ptr(),
        );
        let enable_fn = libc::dlsym(
            libc::RTLD_DEFAULT,
            c"xpc_connection_enable_sim2host_4sim".as_ptr(),
        );
        let dtu_xpc = if !ep_fn.is_null() && !conn_fn.is_null() && !enable_fn.is_null() {
            Some(DtuXpcFns {
                endpoint_create_4sim: std::mem::transmute::<
                    *mut c_void,
                    XpcEndpointCreateMachPort4SimFn,
                >(ep_fn),
                conn_create_from_endpoint: std::mem::transmute::<
                    *mut c_void,
                    XpcConnectionCreateFromEndpointFn,
                >(conn_fn),
                conn_enable_sim2host_4sim: std::mem::transmute::<
                    *mut c_void,
                    XpcConnectionEnableSim2Host4SimFn,
                >(enable_fn),
            })
        } else {
            None
        };

        let indigo_mouse = if mouse_sym.is_null() {
            None
        } else {
            Some(std::mem::transmute::<*mut c_void, IndigoMouseFn>(mouse_sym))
        };

        // On Xcode 27+, DTUHID replaces legacy IndigoHID — allow loading when DTUHID is active
        // even if legacy SimulatorKit/IndigoHID symbols are absent.
        if dtu_xpc.is_none() && (hid_client_cls.is_none() || indigo_mouse.is_none()) {
            return Err(
                "neither DTUHID XPC bridge nor legacy SimulatorKit IndigoHID symbols are available"
                    .to_string(),
            );
        }

        Ok(LoadedFrameworks {
            dev_dir,
            sim_service_ctx_cls,
            hid_client_cls,
            indigo_mouse,
            indigo_keyboard: if kbd_sym.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut c_void, IndigoKeyboardFn>(
                    kbd_sym,
                ))
            },
            indigo_button: if btn_sym.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut c_void, IndigoButtonFn>(btn_sym))
            },
            indigo_arbitrary: if arb_sym.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut c_void, IndigoArbitraryFn>(
                    arb_sym,
                ))
            },
            dtu_xpc,
        })
    });
    match res {
        Ok(fw) => Ok(fw),
        Err(msg) => bail!("{msg}"),
    }
}
