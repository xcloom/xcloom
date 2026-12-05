//! The "Bypass proxy settings" list of the active macOS network service.

use system_configuration::core_foundation::array::{CFArray, CFArrayRef};
use system_configuration::core_foundation::base::{CFType, TCFType};
use system_configuration::core_foundation::string::CFString;
use system_configuration::dynamic_store::SCDynamicStoreBuilder;
use system_configuration::sys::schema_definitions::kSCPropNetProxiesExceptionsList;

pub(super) fn system_proxy_bypass_list() -> Vec<String> {
    let Some(store) = SCDynamicStoreBuilder::new("xcloom").build() else {
        return Vec::new();
    };
    let Some(proxies) = store.get_proxies() else {
        return Vec::new();
    };
    // SAFETY: a constant CFStringRef exported by SystemConfiguration.framework.
    let key = unsafe { CFString::wrap_under_get_rule(kSCPropNetProxiesExceptionsList) };
    let Some(value) = proxies.find(key) else {
        return Vec::new();
    };
    if !value.instance_of::<CFArray>() {
        return Vec::new();
    }
    // SAFETY: `value` was just checked to be a CFArray and stays alive (owned by `proxies`) while
    // the get-rule wrapper retains it.
    let list: CFArray<CFType> =
        unsafe { CFArray::wrap_under_get_rule(value.as_CFTypeRef() as CFArrayRef) };
    list.iter()
        .filter_map(|item| item.downcast::<CFString>().map(|s| s.to_string()))
        .collect()
}
