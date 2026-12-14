#[cfg(not(target_os = "macos"))]
use sha1::Sha1;
#[cfg(not(target_os = "macos"))]
use sha2::{Digest, Sha256};

#[cfg(target_os = "macos")]
mod apple_cc_hash {
    unsafe extern "C" {
        fn CC_SHA1(data: *const u8, len: u32, md: *mut u8) -> *mut u8;
        fn CC_SHA256(data: *const u8, len: u32, md: *mut u8) -> *mut u8;
    }

    pub fn sha1_bytes(data: &[u8]) -> [u8; 20] {
        if data.len() <= u32::MAX as usize {
            let mut out = [0u8; 20];
            unsafe {
                CC_SHA1(data.as_ptr(), data.len() as u32, out.as_mut_ptr());
            }
            out
        } else {
            use sha1::{Digest as _, Sha1};
            Sha1::digest(data).into()
        }
    }

    pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
        if data.len() <= u32::MAX as usize {
            let mut out = [0u8; 32];
            unsafe {
                CC_SHA256(data.as_ptr(), data.len() as u32, out.as_mut_ptr());
            }
            out
        } else {
            use sha2::{Digest as _, Sha256};
            Sha256::digest(data).into()
        }
    }
}

#[inline]
pub(crate) fn fast_sha1(data: &[u8]) -> [u8; 20] {
    #[cfg(target_os = "macos")]
    {
        apple_cc_hash::sha1_bytes(data)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Sha1::digest(data).into()
    }
}

#[inline]
pub(crate) fn fast_sha256(data: &[u8]) -> [u8; 32] {
    #[cfg(target_os = "macos")]
    {
        apple_cc_hash::sha256_bytes(data)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Sha256::digest(data).into()
    }
}
