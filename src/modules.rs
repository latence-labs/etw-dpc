//! Kernel module address table for resolving routine pointers to driver filenames.
//!
//! Uses `NtQuerySystemInformation(SystemModuleInformation = 11)` for exact image spans
//! and falls back to `EnumDeviceDrivers` with spans clamped to [`MAX_FALLBACK_MODULE_SPAN`].

/// Upper bound on an inferred module span when only base addresses are available.
pub const MAX_FALLBACK_MODULE_SPAN: u64 = 32 * 1024 * 1024;

/// Loaded kernel module entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct KernelModule {
    pub base: u64,
    /// Exact image size in bytes, or `0` when unknown (fallback mode).
    pub size: u64,
    pub name: String,
    pub path: String,
}

/// Sorted lookup table mapping kernel addresses to loaded driver filenames.
#[derive(Debug, Clone, Default)]
pub struct KernelModuleTable {
    modules: Vec<KernelModule>,
}

impl KernelModuleTable {
    /// Builds a sorted table from kernel modules, ignoring zero bases or empty names.
    pub fn from_modules(mut modules: Vec<KernelModule>) -> Self {
        modules.retain(|m| m.base != 0 && !m.name.trim().is_empty());
        modules.sort_unstable_by_key(|m| m.base);
        Self { modules }
    }

    /// Builds a fallback table from `(base, name)` pairs when image sizes are unavailable.
    pub fn from_base_addresses(entries: Vec<(u64, String)>) -> Self {
        let modules = entries
            .into_iter()
            .map(|(base, name)| KernelModule {
                base,
                size: 0,
                path: name.clone(),
                name,
            })
            .collect();
        Self::from_modules(modules)
    }

    /// Number of loaded modules in the table.
    pub fn len(&self) -> usize {
        self.modules.len()
    }

    /// Returns `true` if the table contains no modules.
    pub fn is_empty(&self) -> bool {
        self.modules.is_empty()
    }

    /// Returns the sorted slice of modules.
    pub fn modules(&self) -> &[KernelModule] {
        &self.modules
    }

    /// Resolves a kernel routine address to its owning driver filename.
    ///
    /// Exact entries (`size > 0`) match `[base, base + size)`. Fallback entries
    /// (`size == 0`) match `[base, base + min(next_base - base, MAX_FALLBACK_MODULE_SPAN))`.
    pub fn resolve(&self, addr: u64) -> Option<&str> {
        if addr == 0 || self.modules.is_empty() {
            return None;
        }
        let idx = self.modules.partition_point(|m| m.base <= addr);
        let candidate_idx = idx.checked_sub(1)?;
        let candidate = &self.modules[candidate_idx];
        let offset = addr.checked_sub(candidate.base)?;

        let span = if candidate.size > 0 {
            candidate.size
        } else {
            self.modules
                .get(candidate_idx + 1)
                .map(|next| {
                    next.base
                        .saturating_sub(candidate.base)
                        .min(MAX_FALLBACK_MODULE_SPAN)
                })
                .unwrap_or(MAX_FALLBACK_MODULE_SPAN)
        };

        if offset < span {
            Some(candidate.name.as_str())
        } else {
            None
        }
    }

    /// Snapshots all currently loaded kernel modules on Windows.
    /// Returns an empty table on non-Windows targets.
    pub fn snapshot() -> Self {
        #[cfg(target_os = "windows")]
        {
            if let Some(table) = win::snapshot_via_nt_query_system_information() {
                if !table.is_empty() {
                    return table;
                }
            }
            win::snapshot_via_enum_device_drivers().unwrap_or_default()
        }
        #[cfg(not(target_os = "windows"))]
        {
            Self::default()
        }
    }
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn extract_driver_name(path: &str, offset_to_file_name: Option<usize>) -> String {
    let trimmed = path.trim();
    if let Some(offset) = offset_to_file_name {
        if offset < trimmed.len() && trimmed.is_char_boundary(offset) {
            let slice = trimmed[offset..].trim();
            if !slice.is_empty() && !slice.contains(['\\', '/']) {
                return slice.to_string();
            }
        }
    }
    trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .trim()
        .to_string()
}

/// Windows `RTL_PROCESS_MODULE_INFORMATION` returned by `SystemModuleInformation` (class 11).
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct RtlProcessModuleInformation {
    pub section: usize,
    pub mapped_base: usize,
    pub image_base: usize,
    pub image_size: u32,
    pub flags: u32,
    pub load_order_index: u16,
    pub init_order_index: u16,
    pub load_count: u16,
    pub offset_to_file_name: u16,
    pub full_path_name: [u8; 256],
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(std::mem::size_of::<RtlProcessModuleInformation>() == 296);
    assert!(std::mem::align_of::<RtlProcessModuleInformation>() == 8);
};

/// Parses a raw `RTL_PROCESS_MODULES` buffer into a [`KernelModuleTable`].
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn parse_rtl_process_modules(buf: &[u8]) -> Option<KernelModuleTable> {
    let entry_align = std::mem::align_of::<RtlProcessModuleInformation>();
    let entry_size = std::mem::size_of::<RtlProcessModuleInformation>();
    let header_size = entry_align.max(std::mem::size_of::<u32>());
    if buf.len() < header_size {
        return None;
    }

    let count = u32::from_ne_bytes(buf[0..4].try_into().ok()?) as usize;
    let available = buf.len().saturating_sub(header_size) / entry_size;
    let to_read = count.min(available);
    let mut modules = Vec::with_capacity(to_read);

    for i in 0..to_read {
        let start = header_size + i * entry_size;
        let end = start + entry_size;
        let slice = &buf[start..end];

        // SAFETY: `slice.len() == size_of::<RtlProcessModuleInformation>()` and `read_unaligned`
        // handles arbitrary byte alignment.
        let entry: RtlProcessModuleInformation = unsafe {
            std::ptr::read_unaligned(slice.as_ptr().cast::<RtlProcessModuleInformation>())
        };
        let base = entry.image_base as u64;
        let size = entry.image_size as u64;
        if base == 0 || size == 0 {
            continue;
        }
        let nul_pos = entry
            .full_path_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(entry.full_path_name.len());
        let path = String::from_utf8_lossy(&entry.full_path_name[..nul_pos]).into_owned();
        let name = extract_driver_name(&path, Some(entry.offset_to_file_name as usize));
        if name.is_empty() {
            continue;
        }
        modules.push(KernelModule {
            base,
            size,
            name,
            path,
        });
    }

    Some(KernelModuleTable::from_modules(modules))
}

#[cfg(target_os = "windows")]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::sync::OnceLock;
    use windows::core::{PCSTR, PCWSTR};
    use windows::Win32::Foundation::STATUS_INFO_LENGTH_MISMATCH;
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::System::ProcessStatus::{
        EnumDeviceDrivers, GetDeviceDriverBaseNameW, GetDeviceDriverFileNameW,
    };

    const SYSTEM_MODULE_INFORMATION: u32 = 11;
    const MAX_QUERY_BUFFER_BYTES: usize = 64 * 1024 * 1024;

    type NtQuerySystemInformationFn = unsafe extern "system" fn(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;

    static NT_QUERY_SYSTEM_INFO: OnceLock<Option<NtQuerySystemInformationFn>> = OnceLock::new();

    fn nt_query_system_information_fn() -> Option<NtQuerySystemInformationFn> {
        *NT_QUERY_SYSTEM_INFO.get_or_init(|| {
            let ntdll: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
            // SAFETY: `ntdll.dll` is mapped into every Windows process for its lifetime.
            let module = unsafe { GetModuleHandleW(PCWSTR(ntdll.as_ptr())).ok()? };
            // SAFETY: `module` is a valid handle to `ntdll.dll` and the symbol name is NUL-terminated.
            let proc = unsafe {
                GetProcAddress(module, PCSTR(c"NtQuerySystemInformation".as_ptr().cast()))?
            };
            // SAFETY: Matches the NT `NtQuerySystemInformation` ABI in `ntdll.dll`.
            Some(unsafe {
                std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    NtQuerySystemInformationFn,
                >(proc)
            })
        })
    }

    pub(super) fn snapshot_via_nt_query_system_information() -> Option<KernelModuleTable> {
        let query_fn = nt_query_system_information_fn()?;
        let mut buf_bytes: usize = 256 * 1024;

        for _ in 0..6 {
            let words = buf_bytes.div_ceil(std::mem::size_of::<u64>());
            let mut buffer = vec![0u64; words];
            let actual_bytes = words * std::mem::size_of::<u64>();
            let mut return_length: u32 = 0;

            // SAFETY: `buffer` is writable for `actual_bytes` bytes and 8-byte aligned.
            let status = unsafe {
                query_fn(
                    SYSTEM_MODULE_INFORMATION,
                    buffer.as_mut_ptr().cast(),
                    actual_bytes as u32,
                    &mut return_length,
                )
            };

            if status >= 0 {
                let valid_len =
                    if (return_length as usize) > 0 && (return_length as usize) <= actual_bytes {
                        return_length as usize
                    } else {
                        actual_bytes
                    };
                // SAFETY: `buffer` is an initialized `Vec<u64>` covering `actual_bytes` bytes.
                let byte_slice =
                    unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), valid_len) };
                return parse_rtl_process_modules(byte_slice);
            }

            if status == STATUS_INFO_LENGTH_MISMATCH.0 {
                let needed = (return_length as usize)
                    .max(buf_bytes.saturating_mul(2))
                    .saturating_add(16 * 1024);
                if needed > MAX_QUERY_BUFFER_BYTES {
                    return None;
                }
                buf_bytes = needed;
                continue;
            }

            return None;
        }

        None
    }

    pub(super) fn snapshot_via_enum_device_drivers() -> Option<KernelModuleTable> {
        let ptr_size = std::mem::size_of::<*mut c_void>();
        let mut needed: u32 = 0;
        // SAFETY: Passing null with size 0 queries the required buffer size.
        unsafe {
            EnumDeviceDrivers(std::ptr::null_mut(), 0, &mut needed).ok()?;
        }
        if needed == 0 {
            return Some(KernelModuleTable::default());
        }

        let mut capacity = (needed as usize / ptr_size).saturating_add(64);
        let mut drivers: Vec<*mut c_void> = Vec::new();
        for _ in 0..4 {
            drivers.resize(capacity, std::ptr::null_mut());
            let mut cb_needed: u32 = 0;
            let cb = (drivers.len() * ptr_size) as u32;
            // SAFETY: `drivers` is writable for `cb` bytes.
            unsafe {
                EnumDeviceDrivers(drivers.as_mut_ptr(), cb, &mut cb_needed).ok()?;
            }
            let count = (cb_needed as usize) / ptr_size;
            if count <= drivers.len() {
                drivers.truncate(count);
                break;
            }
            capacity = count.saturating_add(64);
        }

        let mut name_buf = [0u16; 260];
        let mut path_buf = [0u16; 520];
        let mut modules = Vec::with_capacity(drivers.len());

        for base_ptr in drivers {
            let base = base_ptr as usize as u64;
            if base == 0 {
                continue;
            }
            // SAFETY: `base_ptr` was returned by `EnumDeviceDrivers` and `name_buf` is valid.
            let name_len =
                unsafe { GetDeviceDriverBaseNameW(base_ptr.cast_const(), &mut name_buf) };
            if name_len == 0 {
                continue;
            }
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize])
                .trim()
                .to_string();
            if name.is_empty() {
                continue;
            }
            // SAFETY: `base_ptr` was returned by `EnumDeviceDrivers` and `path_buf` is valid.
            let path_len =
                unsafe { GetDeviceDriverFileNameW(base_ptr.cast_const(), &mut path_buf) };
            let path = if path_len > 0 {
                String::from_utf16_lossy(&path_buf[..path_len as usize])
                    .trim()
                    .to_string()
            } else {
                name.clone()
            };
            modules.push(KernelModule {
                base,
                size: 0,
                name,
                path,
            });
        }

        Some(KernelModuleTable::from_modules(modules))
    }
}
