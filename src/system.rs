use chrono::{DateTime, Local, SecondsFormat, Utc};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemInfo {
    pub hostname: String,
    pub operating_system: String,
    pub generated_at: String,
    pub generated_at_display: String,
    pub file_stamp: String,
}

impl SystemInfo {
    pub fn collect() -> Self {
        let now = Local::now();
        Self {
            hostname: hostname(),
            operating_system: operating_system(),
            generated_at: now.to_rfc3339_opts(SecondsFormat::Secs, false),
            generated_at_display: now.format("%Y-%m-%d %H:%M:%S %:z").to_string(),
            file_stamp: now.format("%Y%m%d-%H%M%S").to_string(),
        }
    }

    /// Returns the snapshot timestamp in UTC RFC 3339 form (`...Z`) for JSON documents.
    pub fn timestamp_utc(&self) -> String {
        DateTime::parse_from_rfc3339(&self.generated_at)
            .map(|value| {
                value
                    .with_timezone(&Utc)
                    .to_rfc3339_opts(SecondsFormat::Secs, true)
            })
            .unwrap_or_else(|_| self.generated_at.clone())
    }
}

#[cfg(windows)]
fn hostname() -> String {
    use windows_sys::Win32::System::SystemInformation::{
        ComputerNameDnsHostname, GetComputerNameExW,
    };

    let mut buffer = [0u16; 512];
    let mut size = buffer.len() as u32;
    let ok = unsafe { GetComputerNameExW(ComputerNameDnsHostname, buffer.as_mut_ptr(), &mut size) };
    if ok != 0 && size > 0 {
        let length = (size as usize).min(buffer.len());
        return String::from_utf16_lossy(&buffer[..length]);
    }
    environment_hostname()
}

#[cfg(not(windows))]
fn hostname() -> String {
    environment_hostname()
}

fn environment_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}

#[cfg(windows)]
fn operating_system() -> String {
    let product = registry_string("ProductName");
    let display_version = registry_string("DisplayVersion");
    let build = registry_string("CurrentBuildNumber");
    let ubr = registry_dword("UBR");

    let mut description = display_product_name(product, build.as_deref());
    if let Some(version) = display_version.filter(|value| !value.is_empty()) {
        description.push(' ');
        description.push_str(&version);
    }
    if let Some(build) = build.filter(|value| !value.is_empty()) {
        let build_text = match ubr {
            Some(ubr) => format!("{build}.{ubr}"),
            None => build,
        };
        description.push_str(&format!(" (build {build_text})"));
    }
    description
}

fn display_product_name(product: Option<String>, build: Option<&str>) -> String {
    let name = product.unwrap_or_else(|| "Windows".to_string());
    let is_windows_11 = build
        .and_then(|value| value.trim().parse::<u32>().ok())
        .is_some_and(|number| number >= 22000);
    if is_windows_11 {
        if let Some(rest) = name.strip_prefix("Windows 10 ") {
            return format!("Windows 11 {rest}");
        }
    }
    name
}

#[cfg(not(windows))]
fn operating_system() -> String {
    format!("{} ({})", std::env::consts::OS, std::env::consts::ARCH)
}

#[cfg(windows)]
fn to_wide_null(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn registry_string(value_name: &str) -> Option<String> {
    use std::ffi::c_void;
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};

    const SUBKEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let subkey = to_wide_null(SUBKEY);
    let value = to_wide_null(value_name);
    let mut buffer = [0u16; 512];
    let mut byte_len = (buffer.len() * size_of::<u16>()) as u32;

    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buffer.as_mut_ptr().cast::<c_void>(),
            &mut byte_len,
        )
    };
    if status != 0 {
        return None;
    }

    let length = ((byte_len as usize) / 2).min(buffer.len());
    let end = buffer[..length]
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(length);
    let text = String::from_utf16_lossy(&buffer[..end]).trim().to_string();
    (!text.is_empty()).then_some(text)
}

#[cfg(windows)]
fn registry_dword(value_name: &str) -> Option<u32> {
    use std::ffi::c_void;
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW,
    };

    const SUBKEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let subkey = to_wide_null(SUBKEY);
    let value = to_wide_null(value_name);
    let mut data: u32 = 0;
    let mut byte_len = size_of::<u32>() as u32;

    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut data as *mut u32).cast::<c_void>(),
            &mut byte_len,
        )
    };
    (status == 0).then_some(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_plausible_system_information() {
        let info = SystemInfo::collect();
        assert!(!info.hostname.is_empty());
        assert!(!info.operating_system.is_empty());
        assert!(!info.generated_at.is_empty());
        assert_eq!(info.file_stamp.len(), 15, "expected YYYYMMDD-HHMMSS stamp");
        assert!(info.generated_at.contains('T'));
    }

    #[test]
    fn windows_11_product_name_is_derived_from_build_number() {
        assert_eq!(
            display_product_name(Some("Windows 10 Pro".to_string()), Some("26200")),
            "Windows 11 Pro"
        );
        assert_eq!(
            display_product_name(Some("Windows 10 Pro".to_string()), Some("19045")),
            "Windows 10 Pro"
        );
        assert_eq!(
            display_product_name(Some("Windows Server 2025".to_string()), Some("26100")),
            "Windows Server 2025"
        );
        assert_eq!(display_product_name(None, None), "Windows");
    }
}
