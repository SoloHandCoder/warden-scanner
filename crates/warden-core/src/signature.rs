//! Authenticode (code-signing) checks, using Windows' own WinVerifyTrust.
//!
//! Files signed by a trusted publisher can skip the slower YARA and heuristic
//! checks. Hash checks always run, because stolen certificates do exist.

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum SignatureStatus {
    /// Valid signature that chains to a trusted root.
    Signed { signer: Option<String> },
    /// No signature at all.
    Unsigned,
    /// A signature exists but the file was changed after signing, or the
    /// certificate was revoked or explicitly distrusted.
    Invalid { reason: String },
    /// A signature exists but can't be confirmed as trusted (expired without a
    /// timestamp, self-signed, or the certificate chain couldn't be built
    /// offline). Treated like an unsigned file, without a finding of its own.
    Untrusted,
    /// Could not be checked (not on Windows, or the check itself failed).
    Unknown,
}

impl SignatureStatus {
    pub fn is_signed(&self) -> bool {
        matches!(self, SignatureStatus::Signed { .. })
    }

    pub fn signer(&self) -> Option<&str> {
        match self {
            SignatureStatus::Signed { signer } => signer.as_deref(),
            _ => None,
        }
    }
}

/// Publishers whose valid signatures let Warden skip deep checks.
const TRUSTED_PUBLISHERS: &[&str] = &[
    "Microsoft Corporation",
    "Microsoft Windows",
    "Microsoft Windows Publisher",
    "Microsoft Windows Hardware Compatibility Publisher",
    "Google LLC",
    "Mozilla Corporation",
    "Apple Inc.",
    "Intel Corporation",
    "NVIDIA Corporation",
    "Advanced Micro Devices, Inc.",
    "Adobe Inc.",
    "Valve Corp.",
    "Oracle America, Inc.",
];

pub fn is_trusted_publisher(status: &SignatureStatus) -> bool {
    status
        .signer()
        .is_some_and(|s| TRUSTED_PUBLISHERS.iter().any(|t| s.eq_ignore_ascii_case(t)))
}

/// Check a file's signature: embedded first, then Windows' catalog files
/// (most built-in Windows programs are catalog-signed).
pub fn verify(path: &Path) -> SignatureStatus {
    #[cfg(windows)]
    {
        win::verify(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        SignatureStatus::Unknown
    }
}

#[cfg(windows)]
mod win {
    use super::SignatureStatus;
    use crate::winutil::wide;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use windows::core::{GUID, PCWSTR};
    use windows::Win32::Foundation::{HANDLE, HWND};
    use windows::Win32::Security::Cryptography::Catalog::*;
    use windows::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
    use windows::Win32::Security::WinTrust::*;

    const TRUST_E_NOSIGNATURE: i32 = 0x800B0100u32 as i32;
    const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B0003u32 as i32;
    const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B0001u32 as i32;
    const TRUST_E_BAD_DIGEST: i32 = 0x80096010u32 as i32;
    const CERT_E_REVOKED: i32 = 0x800B010Cu32 as i32;
    const TRUST_E_EXPLICIT_DISTRUST: i32 = 0x800B0111u32 as i32;

    /// Map a failed WinVerifyTrust result to a status. Only failures that point
    /// at tampering or a known-bad certificate count as Invalid.
    fn failure(code: i32) -> SignatureStatus {
        let reason = match code {
            TRUST_E_BAD_DIGEST => "the file was changed after it was signed",
            CERT_E_REVOKED => "the signing certificate has been revoked",
            TRUST_E_EXPLICIT_DISTRUST => "the signing certificate is marked as distrusted",
            _ => return SignatureStatus::Untrusted,
        };
        SignatureStatus::Invalid { reason: reason.into() }
    }

    pub fn verify(path: &Path) -> SignatureStatus {
        let wpath = wide(path.as_os_str());
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(wpath.as_ptr()),
            ..Default::default()
        };
        let mut data = base_data();
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file_info;
        let (code, signer) = run(&mut data);
        match code {
            0 => SignatureStatus::Signed { signer },
            TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
                // Newer catalogs use SHA-256; older ones (some drivers and
                // Windows components) still use SHA-1.
                verify_catalog(path, windows::core::w!("SHA256"))
                    .or_else(|| verify_catalog(path, windows::core::w!("SHA1")))
                    .unwrap_or(SignatureStatus::Unsigned)
            }
            other => failure(other),
        }
    }

    fn base_data() -> WINTRUST_DATA {
        WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwStateAction: WTD_STATEACTION_VERIFY,
            // Never go to the network while scanning.
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
            dwUIContext: WTD_UICONTEXT_EXECUTE,
            ..Default::default()
        }
    }

    /// Run WinVerifyTrust, read the signer name, then release the state.
    fn run(data: &mut WINTRUST_DATA) -> (i32, Option<String>) {
        let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        unsafe {
            let code = WinVerifyTrust(HWND::default(), &mut action, data as *mut _ as *mut _);
            let signer = if code == 0 {
                signer_name(data.hWVTStateData)
            } else {
                None
            };
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(HWND::default(), &mut action, data as *mut _ as *mut _);
            (code, signer)
        }
    }

    unsafe fn signer_name(state: HANDLE) -> Option<String> {
        unsafe {
            let prov = WTHelperProvDataFromStateData(state);
            if prov.is_null() {
                return None;
            }
            let sgnr = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
            if sgnr.is_null() || (*sgnr).csCertChain == 0 || (*sgnr).pasCertChain.is_null() {
                return None;
            }
            let cert = (*(*sgnr).pasCertChain).pCert;
            if cert.is_null() {
                return None;
            }
            let mut buf = [0u16; 256];
            let n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf));
            (n > 1).then(|| String::from_utf16_lossy(&buf[..n as usize - 1]))
        }
    }

    /// Look the file's hash up in the system catalogs, and verify the catalog.
    fn verify_catalog(path: &Path, algorithm: PCWSTR) -> Option<SignatureStatus> {
        let file = std::fs::File::open(path).ok()?;
        let hfile = HANDLE(file.as_raw_handle());
        unsafe {
            let mut admin: isize = 0;
            CryptCATAdminAcquireContext2(&mut admin, None, algorithm, None, None).ok()?;
            let result = (|| {
                let mut size: u32 = 0;
                let _ = CryptCATAdminCalcHashFromFileHandle2(admin, hfile, &mut size, None, None);
                if size == 0 {
                    return None;
                }
                let mut hash = vec![0u8; size as usize];
                CryptCATAdminCalcHashFromFileHandle2(admin, hfile, &mut size, Some(hash.as_mut_ptr()), None).ok()?;
                let cat = CryptCATAdminEnumCatalogFromHash(admin, &hash, None, None);
                if cat == 0 {
                    return None;
                }
                let mut info = CATALOG_INFO {
                    cbStruct: size_of::<CATALOG_INFO>() as u32,
                    ..Default::default()
                };
                let ok = CryptCATCatalogInfoFromContext(cat, &mut info, 0).is_ok();
                let status = if ok {
                    let tag: Vec<u16> = hex::encode_upper(&hash).encode_utf16().chain([0]).collect();
                    let wpath = wide(path.as_os_str());
                    let mut cat_info = WINTRUST_CATALOG_INFO {
                        cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                        pcwszCatalogFilePath: PCWSTR(info.wszCatalogFile.as_ptr()),
                        pcwszMemberTag: PCWSTR(tag.as_ptr()),
                        pcwszMemberFilePath: PCWSTR(wpath.as_ptr()),
                        hMemberFile: hfile,
                        pbCalculatedFileHash: hash.as_mut_ptr(),
                        cbCalculatedFileHash: hash.len() as u32,
                        hCatAdmin: admin,
                        ..Default::default()
                    };
                    let mut data = base_data();
                    data.dwUnionChoice = WTD_CHOICE_CATALOG;
                    data.Anonymous.pCatalog = &mut cat_info;
                    let (code, signer) = run(&mut data);
                    Some(if code == 0 {
                        SignatureStatus::Signed { signer }
                    } else {
                        failure(code)
                    })
                } else {
                    None
                };
                let _ = CryptCATAdminReleaseCatalogContext(admin, cat, 0);
                status
            })();
            let _ = CryptCATAdminReleaseContext(admin, 0);
            result
        }
    }
}
