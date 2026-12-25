//! Offline Authenticode presence/validity check through WinVerifyTrust.

use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows::Win32::Foundation::{HANDLE, HWND, TRUST_E_NOSIGNATURE};
use windows::Win32::Security::Cryptography::{
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_SHA256_HASH_PROP_ID, CertGetCertificateContextProperty,
    CertGetNameStringW,
};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvSignerFromChain,
    WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::core::PCWSTR;

use crate::probe::{SignatureInspection, SignatureState};

/// Verify Authenticode and, for a valid signature, also return the primary
/// signer display name and leaf certificate SHA-256. Hunter uses those
/// identities to decide whether a same-directory DLL belongs to the same
/// signed software payload as its startup target.
pub fn verify_offline_with_signer(path: &Path) -> SignatureInspection {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: windows::Win32::Security::WinTrust::WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: HANDLE::default(),
        pwszURLReference: windows::core::PWSTR::null(),
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        dwUIContext: Default::default(),
        pSignatureSettings: std::ptr::null_mut(),
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let result = unsafe {
        WinVerifyTrust(
            HWND(std::ptr::null_mut()),
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        )
    };
    let (state, signer, signer_cert_sha256) = if result == 0 {
        let (signer, fingerprint) = unsafe { signer_details(data.hWVTStateData) };
        (SignatureState::Valid, signer, fingerprint)
    } else if result as u32 == TRUST_E_NOSIGNATURE.0 as u32 {
        (SignatureState::Unsigned, None, None)
    } else {
        // The file may have a signature that is invalid, expired, distrusted,
        // or cannot be checked offline. In all of those cases a positive
        // "valid" claim would be wrong.
        (SignatureState::Invalid, None, None)
    };
    // Always release state data, including for verification failures.
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    let _ = unsafe {
        WinVerifyTrust(
            HWND(std::ptr::null_mut()),
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        )
    };
    SignatureInspection {
        state,
        signer,
        signer_cert_sha256,
    }
}

unsafe fn signer_details(state_data: HANDLE) -> (Option<String>, Option<String>) {
    let provider = unsafe { WTHelperProvDataFromStateData(state_data) };
    if provider.is_null() {
        return (None, None);
    }
    let signer = unsafe { WTHelperGetProvSignerFromChain(provider, 0, false, 0) };
    if signer.is_null() {
        return (None, None);
    }
    let signer = unsafe { &*signer };
    if signer.csCertChain == 0 || signer.pasCertChain.is_null() {
        return (None, None);
    }
    let cert = unsafe { (*signer.pasCertChain).pCert };
    if cert.is_null() {
        return (None, None);
    }
    let fingerprint = unsafe { certificate_sha256(cert) };
    let name = unsafe { certificate_display_name(cert) };
    (name, fingerprint)
}

unsafe fn certificate_sha256(
    cert: *const windows::Win32::Security::Cryptography::CERT_CONTEXT,
) -> Option<String> {
    let mut size = 0u32;
    unsafe {
        CertGetCertificateContextProperty(cert, CERT_SHA256_HASH_PROP_ID, None, &mut size).ok()?;
    }
    if size == 0 {
        return None;
    }
    let mut hash = vec![0u8; size as usize];
    unsafe {
        CertGetCertificateContextProperty(
            cert,
            CERT_SHA256_HASH_PROP_ID,
            Some(hash.as_mut_ptr().cast()),
            &mut size,
        )
        .ok()?;
    }
    hash.truncate(size as usize);
    let mut hex = String::with_capacity(hash.len() * 2);
    for byte in hash {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Some(hex)
}

unsafe fn certificate_display_name(
    cert: *const windows::Win32::Security::Cryptography::CERT_CONTEXT,
) -> Option<String> {
    let needed = unsafe { CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, None) };
    if needed <= 1 {
        return None;
    }
    let mut buffer = vec![0u16; needed as usize];
    let written = unsafe {
        CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            None,
            Some(&mut buffer),
        )
    };
    if written <= 1 {
        return None;
    }
    buffer.truncate(written as usize - 1);
    String::from_utf16(&buffer)
        .ok()
        .filter(|name| !name.is_empty())
}
