//! Offline Authenticode presence/validity check through WinVerifyTrust.

use std::fs::File;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows::Win32::Foundation::{HANDLE, HWND, TRUST_E_NOSIGNATURE};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::Cryptography::{
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_SHA256_HASH_PROP_ID, CertGetCertificateContextProperty,
    CertGetNameStringW,
};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::core::PCWSTR;

use crate::probe::{SignatureInspection, SignatureState};

/// Verify Authenticode and, for a valid signature, also return the primary
/// signer display name and leaf certificate SHA-256. Hunter uses those
/// identities to decide whether a same-directory DLL belongs to the same
/// signed software payload as its startup target.
pub fn verify_offline_with_signer(path: &Path) -> SignatureInspection {
    let embedded = verify_embedded_offline(path);
    if embedded.state != SignatureState::Valid
        && let Some(catalog) = verify_catalog_offline(path)
    {
        return catalog;
    }
    embedded
}

fn verify_embedded_offline(path: &Path) -> SignatureInspection {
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

fn verify_catalog_offline(path: &Path) -> Option<SignatureInspection> {
    let file = File::open(path).ok()?;
    let file_wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let algorithm: Vec<u16> = "SHA256\0".encode_utf16().collect();
    let mut admin: isize = 0;
    unsafe {
        CryptCATAdminAcquireContext2(&mut admin, None, PCWSTR(algorithm.as_ptr()), None, None)
            .ok()?;
    }
    let admin = CatalogAdmin(admin);
    let file_handle = HANDLE(file.as_raw_handle());
    let mut hash_length = 0u32;
    // The first call is expected to fail with ERROR_INSUFFICIENT_BUFFER while
    // returning the required buffer size; a zero size means no hash is available.
    let _ = unsafe {
        CryptCATAdminCalcHashFromFileHandle2(admin.0, file_handle, &mut hash_length, None, None)
    };
    if hash_length == 0 {
        return None;
    }
    let mut hash = vec![0u8; hash_length as usize];
    unsafe {
        CryptCATAdminCalcHashFromFileHandle2(
            admin.0,
            file_handle,
            &mut hash_length,
            Some(hash.as_mut_ptr()),
            None,
        )
        .ok()?;
    }
    hash.truncate(hash_length as usize);
    let member_tag = catalog_member_tag(&hash);
    let mut previous: isize = 0;
    let mut saw_catalog = false;
    let mut attempts = 0usize;
    while attempts < 128 {
        let mut previous_arg = previous;
        let catalog = unsafe {
            CryptCATAdminEnumCatalogFromHash(admin.0, &hash, None, Some(&mut previous_arg))
        };
        if catalog == 0 {
            if previous_arg != 0 {
                let _ = unsafe { CryptCATAdminReleaseCatalogContext(admin.0, previous_arg, 0) };
            }
            previous = 0;
            break;
        }
        previous = catalog;
        saw_catalog = true;
        attempts += 1;
        if let Some(inspection) = verify_catalog_context(
            admin.0,
            catalog,
            file_handle,
            &file_wide,
            &member_tag,
            &mut hash,
        ) && inspection.state == SignatureState::Valid
        {
            let _ = unsafe { CryptCATAdminReleaseCatalogContext(admin.0, previous, 0) };
            return Some(inspection);
        }
    }
    if previous != 0 {
        let _ = unsafe { CryptCATAdminReleaseCatalogContext(admin.0, previous, 0) };
    }
    saw_catalog.then_some(SignatureInspection {
        state: SignatureState::Invalid,
        signer: None,
        signer_cert_sha256: None,
    })
}

fn verify_catalog_context(
    admin: isize,
    catalog: isize,
    file_handle: HANDLE,
    file_wide: &[u16],
    member_tag: &[u16],
    hash: &mut [u8],
) -> Option<SignatureInspection> {
    let mut catalog_info = CATALOG_INFO {
        cbStruct: size_of::<CATALOG_INFO>() as u32,
        ..Default::default()
    };
    unsafe {
        CryptCATCatalogInfoFromContext(catalog, &mut catalog_info, 0).ok()?;
    }
    let mut catalog_data = WINTRUST_CATALOG_INFO {
        cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
        dwCatalogVersion: 0,
        pcwszCatalogFilePath: PCWSTR(catalog_info.wszCatalogFile.as_ptr()),
        pcwszMemberTag: PCWSTR(member_tag.as_ptr()),
        pcwszMemberFilePath: PCWSTR(file_wide.as_ptr()),
        hMemberFile: file_handle,
        pbCalculatedFileHash: hash.as_mut_ptr(),
        cbCalculatedFileHash: hash.len() as u32,
        pcCatalogContext: std::ptr::null_mut(),
        hCatAdmin: admin,
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_CATALOG,
        Anonymous: windows::Win32::Security::WinTrust::WINTRUST_DATA_0 {
            pCatalog: &mut catalog_data,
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
    let inspection = if result == 0 {
        let (signer, signer_cert_sha256) = unsafe { signer_details(data.hWVTStateData) };
        SignatureInspection {
            state: SignatureState::Valid,
            signer,
            signer_cert_sha256,
        }
    } else {
        SignatureInspection {
            state: SignatureState::Invalid,
            signer: None,
            signer_cert_sha256: None,
        }
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    let _ = unsafe {
        WinVerifyTrust(
            HWND(std::ptr::null_mut()),
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        )
    };
    Some(inspection)
}

fn catalog_member_tag(hash: &[u8]) -> Vec<u16> {
    let mut tag = String::with_capacity(hash.len() * 2 + 1);
    for byte in hash {
        use std::fmt::Write as _;
        let _ = write!(tag, "{byte:02X}");
    }
    tag.encode_utf16().chain(std::iter::once(0)).collect()
}

struct CatalogAdmin(isize);

impl Drop for CatalogAdmin {
    fn drop(&mut self) {
        let _ = unsafe { CryptCATAdminReleaseContext(self.0, 0) };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_signed_system_binary_is_verified_when_present() {
        let Some(windows_dir) = std::env::var_os("SystemRoot") else {
            return;
        };
        for relative in [
            r"System32\wdi.dll",
            r"System32\usbceip.dll",
            r"System32\WinBioPlugIns\FaceFodUninstaller.exe",
            r"System32\RAServer.exe",
        ] {
            let path = Path::new(&windows_dir).join(relative);
            if !path.is_file() {
                continue;
            }
            let signature = verify_offline_with_signer(&path);
            assert_eq!(signature.state, SignatureState::Valid, "{relative}");
            assert!(
                signature
                    .signer
                    .as_deref()
                    .is_some_and(crate::probe::is_microsoft_publisher_name),
                "unexpected signer for {relative}: {:?}",
                signature.signer
            );
        }
    }
}
