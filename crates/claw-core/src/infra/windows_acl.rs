// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{ClawError, Result};
use std::{io, os::windows::ffi::OsStrExt, path::Path, ptr::null_mut};
use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, LocalFree},
    Security::Authorization::{
        BuildTrusteeWithSidW, ConvertStringSidToSidW, GetEffectiveRightsFromAclW,
        GetNamedSecurityInfoW, SE_FILE_OBJECT,
    },
    Security::{
        ACL, GetSecurityDescriptorDacl, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

const WRITE_MASK: u32 = 0x4000_0000
    | 0x1000_0000
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000
    | 0x0000_0002
    | 0x0000_0004
    | 0x0000_0010
    | 0x0000_0040;

pub(crate) fn validate_secure_path(path: &Path) -> Result<()> {
    let descriptor = SecurityDescriptor::from_path(path)?;
    descriptor.validate_owner(path)?;
    descriptor.validate_dacl(path)?;
    Ok(())
}

struct SecurityDescriptor {
    raw: *mut core::ffi::c_void,
    owner: *mut core::ffi::c_void,
    dacl: *mut ACL,
}

impl SecurityDescriptor {
    fn from_path(path: &Path) -> Result<Self> {
        let path_wide = to_wide(path);
        let mut owner = null_mut();
        let mut group = null_mut();
        let mut dacl = null_mut();
        let mut sacl = null_mut();
        let mut descriptor = null_mut();

        let result = unsafe {
            GetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION
                    | windows_sys::Win32::Security::DACL_SECURITY_INFORMATION,
                &mut owner,
                &mut group,
                &mut dacl,
                &mut sacl,
                &mut descriptor,
            )
        };

        if result != ERROR_SUCCESS {
            return Err(io_error(
                path,
                format!("failed to read Windows security descriptor: {result}"),
            ));
        }

        Ok(Self {
            raw: descriptor,
            owner,
            dacl,
        })
    }

    fn validate_owner(&self, path: &Path) -> Result<()> {
        if self.owner.is_null() {
            return Err(io_error(
                path,
                "security descriptor does not expose an owner",
            ));
        }

        if !current_user_is_owner(self.owner, path)? {
            return Err(io_error(
                path,
                "directory is not owned by the current user or service account",
            ));
        }

        Ok(())
    }

    fn validate_dacl(&self, path: &Path) -> Result<()> {
        let mut present = 0;
        let mut dacl = self.dacl;
        let mut defaulted = 0;

        let has_dacl =
            unsafe { GetSecurityDescriptorDacl(self.raw, &mut present, &mut dacl, &mut defaulted) };
        if has_dacl == 0 {
            return Err(io_error(path, "failed to read Windows DACL"));
        }

        if present == 0 || dacl.is_null() {
            return Err(io_error(path, "directory must have an explicit DACL"));
        }

        for sid_type in broad_sid_types() {
            if trustee_has_write_access(dacl, sid_type, path)? {
                return Err(io_error(
                    path,
                    format!(
                        "directory grants write access to a broad Windows principal: {:?}",
                        sid_type
                    ),
                ));
            }
        }

        Ok(())
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                let _ = LocalFree(self.raw);
            }
        }
    }
}

fn trustee_has_write_access(dacl: *mut ACL, sid_type: WellKnownSid, path: &Path) -> Result<bool> {
    let sid = well_known_sid(sid_type, path)?;
    let mut trustee = windows_sys::Win32::Security::Authorization::TRUSTEE_W::default();
    unsafe {
        BuildTrusteeWithSidW(&mut trustee, sid);
    }

    let mut rights: u32 = 0;
    let result =
        unsafe { GetEffectiveRightsFromAclW(dacl as *const ACL, &mut trustee, &mut rights) };
    free_sid(sid);

    if result != ERROR_SUCCESS {
        return Err(io_error(
            path,
            format!("failed to evaluate Windows ACL for broad principal: {result}"),
        ));
    }

    Ok(rights & WRITE_MASK != 0)
}

fn current_user_is_owner(owner_sid: *mut core::ffi::c_void, path: &Path) -> Result<bool> {
    let mut token: windows_sys::Win32::Foundation::HANDLE = null_mut();
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if opened == 0 {
        return Err(io_error(path, "failed to open current process token"));
    }

    let mut needed = 0_u32;
    unsafe {
        let _ = GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
    }

    let mut buffer = vec![0_u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr() as *mut core::ffi::c_void,
            needed,
            &mut needed,
        )
    };

    unsafe {
        windows_sys::Win32::Foundation::CloseHandle(token);
    }

    if ok == 0 {
        return Err(io_error(path, "failed to read current user token"));
    }

    let token_user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
    Ok(unsafe { windows_sys::Win32::Security::EqualSid(owner_sid, token_user.User.Sid) } != 0)
}

#[derive(Clone, Copy, Debug)]
enum WellKnownSid {
    World,
    AuthenticatedUser,
    BuiltinUsers,
    BuiltinGuests,
    Interactive,
    Anonymous,
    Network,
    Batch,
}

fn broad_sid_types() -> [WellKnownSid; 8] {
    [
        WellKnownSid::World,
        WellKnownSid::AuthenticatedUser,
        WellKnownSid::BuiltinUsers,
        WellKnownSid::BuiltinGuests,
        WellKnownSid::Interactive,
        WellKnownSid::Anonymous,
        WellKnownSid::Network,
        WellKnownSid::Batch,
    ]
}

fn well_known_sid(sid_type: WellKnownSid, path: &Path) -> Result<*mut core::ffi::c_void> {
    let sid_label = match sid_type {
        WellKnownSid::World => "WD",
        WellKnownSid::AuthenticatedUser => "AU",
        WellKnownSid::BuiltinUsers => "BU",
        WellKnownSid::BuiltinGuests => "BG",
        WellKnownSid::Interactive => "IU",
        WellKnownSid::Anonymous => "AN",
        WellKnownSid::Network => "NU",
        WellKnownSid::Batch => "BA",
    };

    let sid_wide = to_wide_str(sid_label);
    let mut sid = null_mut();
    let ok = unsafe { ConvertStringSidToSidW(sid_wide.as_ptr(), &mut sid) };

    if ok == 0 {
        return Err(io_error(
            path,
            format!("failed to create well-known SID {sid_label}"),
        ));
    }

    Ok(sid)
}

fn free_sid(sid: *mut core::ffi::c_void) {
    if !sid.is_null() {
        unsafe {
            let _ = LocalFree(sid);
        }
    }
}

fn to_wide(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn to_wide_str(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn io_error(path: &Path, message: impl Into<String>) -> ClawError {
    ClawError::Io {
        path: path.to_path_buf(),
        source: io::Error::other(message.into()),
    }
}
