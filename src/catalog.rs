//! Built-in lookup table of common Windows kernel drivers observed in DPC/ISR traces.

use std::collections::HashMap;
use std::sync::OnceLock;

/// Broad hardware or subsystem category for a Windows kernel driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
pub enum DriverCategory {
    Gpu,
    Network,
    Audio,
    Usb,
    Storage,
    System,
    AntiCheat,
    Monitoring,
}

impl DriverCategory {
    /// Returns the lowercase identifier string for this category.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gpu => "gpu",
            Self::Network => "network",
            Self::Audio => "audio",
            Self::Usb => "usb",
            Self::Storage => "storage",
            Self::System => "system",
            Self::AntiCheat => "anticheat",
            Self::Monitoring => "monitoring",
        }
    }
}

/// Static metadata entry for a known Windows kernel driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct DriverCatalogEntry {
    pub driver_name: &'static str,
    pub category: DriverCategory,
    pub label: &'static str,
    pub note: &'static str,
}

/// Static catalog of 53 common Windows kernel drivers keyed by lowercase filename.
pub const DRIVER_CATALOG: &[DriverCatalogEntry] = &[
    DriverCatalogEntry {
        driver_name: "nvlddmkm.sys",
        category: DriverCategory::Gpu,
        label: "NVIDIA Graphics Driver",
        note: "Spikes often come from outdated drivers, power-saving transitions, or legacy interrupts.",
    },
    DriverCatalogEntry {
        driver_name: "amdkmdag.sys",
        category: DriverCategory::Gpu,
        label: "AMD Radeon Graphics Driver",
        note: "Commonly tied to driver version, ULPS sleep transitions, or PCIe link power management.",
    },
    DriverCatalogEntry {
        driver_name: "amdkmdap.sys",
        category: DriverCategory::Gpu,
        label: "AMD Radeon Display Driver",
        note: "AMD display kernel component; check for a recent WHQL Radeon release.",
    },
    DriverCatalogEntry {
        driver_name: "igdkmd64.sys",
        category: DriverCategory::Gpu,
        label: "Intel Graphics Driver (UHD / Iris)",
        note: "Intel integrated GPU driver; update the graphics package or check display routing.",
    },
    DriverCatalogEntry {
        driver_name: "igdkmdn64.sys",
        category: DriverCategory::Gpu,
        label: "Intel Graphics Driver (Arc / Xe)",
        note: "Intel Arc/Xe driver; elevated peaks typically indicate an outdated driver build.",
    },
    DriverCatalogEntry {
        driver_name: "dxgkrnl.sys",
        category: DriverCategory::Gpu,
        label: "DirectX Graphics Kernel",
        note: "Coordinates GPU drivers, MPO, and HAGS; spikes usually reflect the display driver.",
    },
    DriverCatalogEntry {
        driver_name: "dxgmms2.sys",
        category: DriverCategory::Gpu,
        label: "DirectX Graphics Memory Manager",
        note: "Handles VRAM allocations and paging; spikes can appear during VRAM oversubscription.",
    },
    DriverCatalogEntry {
        driver_name: "nvvhci.sys",
        category: DriverCategory::Gpu,
        label: "NVIDIA Virtual Host Controller",
        note: "NVIDIA virtual host device driver; a minimal GPU driver install often resolves spikes.",
    },
    DriverCatalogEntry {
        driver_name: "ndis.sys",
        category: DriverCategory::Network,
        label: "Windows NDIS Network Stack",
        note: "Bridges Windows and NIC drivers; check Energy-Efficient Ethernet and interrupt moderation.",
    },
    DriverCatalogEntry {
        driver_name: "tcpip.sys",
        category: DriverCategory::Network,
        label: "Windows TCP/IP Stack",
        note: "Processes network packets; spikes often correlate with VPN filters or outdated NIC drivers.",
    },
    DriverCatalogEntry {
        driver_name: "rtwlanu.sys",
        category: DriverCategory::Network,
        label: "Realtek USB Wi-Fi Driver",
        note: "USB Wi-Fi adapters frequently spike during background channel scans.",
    },
    DriverCatalogEntry {
        driver_name: "rtwlane.sys",
        category: DriverCategory::Network,
        label: "Realtek PCIe Wi-Fi Driver",
        note: "Update the vendor WLAN driver and check wireless power-saving settings.",
    },
    DriverCatalogEntry {
        driver_name: "rtwlane6.sys",
        category: DriverCategory::Network,
        label: "Realtek Wi-Fi 6 PCIe Driver",
        note: "WLAN driver updates and reduced background roaming scans lower peak times.",
    },
    DriverCatalogEntry {
        driver_name: "netwtw10.sys",
        category: DriverCategory::Network,
        label: "Intel Wi-Fi Driver (AX200 / AX201)",
        note: "Keep the Intel Wireless driver updated; background scans can cause brief peaks.",
    },
    DriverCatalogEntry {
        driver_name: "netwtw12.sys",
        category: DriverCategory::Network,
        label: "Intel Wi-Fi Driver (AX210 / AX211)",
        note: "Older AX210/AX211 releases can spike during channel switches.",
    },
    DriverCatalogEntry {
        driver_name: "netwtw14.sys",
        category: DriverCategory::Network,
        label: "Intel Wi-Fi 6E/7 Driver (BE200 / AX211)",
        note: "Check MIMO/U-APSD power-saving settings and keep the driver current.",
    },
    DriverCatalogEntry {
        driver_name: "mtkwl6ex.sys",
        category: DriverCategory::Network,
        label: "MediaTek / AMD RZ616 Wi-Fi Driver",
        note: "Common AM5 Wi-Fi 6E module; check motherboard vendor WLAN updates.",
    },
    DriverCatalogEntry {
        driver_name: "rt640x64.sys",
        category: DriverCategory::Network,
        label: "Realtek PCIe GbE Ethernet Driver",
        note: "Disable Energy-Efficient Ethernet (EEE) and update the Realtek driver.",
    },
    DriverCatalogEntry {
        driver_name: "rt25cx21x64.sys",
        category: DriverCategory::Network,
        label: "Realtek 2.5GbE Ethernet Driver",
        note: "Update the NetAdapterCx driver and disable EEE power saving.",
    },
    DriverCatalogEntry {
        driver_name: "e1d68x64.sys",
        category: DriverCategory::Network,
        label: "Intel I219-V Ethernet Driver",
        note: "Check EEE/Ultra Low Power settings and update the Intel wired driver.",
    },
    DriverCatalogEntry {
        driver_name: "e2fn.sys",
        category: DriverCategory::Network,
        label: "Intel I225 / I226 2.5GbE Driver",
        note: "Known to spike when EEE is active or driver/firmware is outdated.",
    },
    DriverCatalogEntry {
        driver_name: "e2f.sys",
        category: DriverCategory::Network,
        label: "Intel I225 / I226 Ethernet Driver",
        note: "NDIS driver for Intel I225/I226; update the Intel release and disable EEE.",
    },
    DriverCatalogEntry {
        driver_name: "kfeco10x64.sys",
        category: DriverCategory::Network,
        label: "Killer Network Driver",
        note: "Control center packet filtering adds overhead; prefer the standalone INF driver.",
    },
    DriverCatalogEntry {
        driver_name: "afd.sys",
        category: DriverCategory::Network,
        label: "Windows Ancillary Function Driver (AFD)",
        note: "Winsock kernel layer; spikes often originate from firewalls, VPNs, or heavy I/O.",
    },
    DriverCatalogEntry {
        driver_name: "hdaudbus.sys",
        category: DriverCategory::Audio,
        label: "High Definition Audio Bus",
        note: "Drives onboard and HDMI/DP audio controllers; disable unused HDMI audio endpoints.",
    },
    DriverCatalogEntry {
        driver_name: "portcls.sys",
        category: DriverCategory::Audio,
        label: "Windows Audio Port Class Driver",
        note: "Audio kernel class driver; high peaks can cause audible dropouts or crackling.",
    },
    DriverCatalogEntry {
        driver_name: "rtkv64.sys",
        category: DriverCategory::Audio,
        label: "Realtek Audio Driver",
        note: "Onboard Realtek audio; update from the motherboard vendor or latest UAD release.",
    },
    DriverCatalogEntry {
        driver_name: "rtkvhd64.sys",
        category: DriverCategory::Audio,
        label: "Realtek HD Audio Driver",
        note: "Older builds or bundled DSP suites can inflate DPC duration.",
    },
    DriverCatalogEntry {
        driver_name: "usbaudio.sys",
        category: DriverCategory::Audio,
        label: "Windows USB Audio 1.0 Driver",
        note: "Connect USB DACs/headsets directly to rear motherboard ports and check USB suspend.",
    },
    DriverCatalogEntry {
        driver_name: "usbaudio2.sys",
        category: DriverCategory::Audio,
        label: "Windows USB Audio 2.0 Driver",
        note: "Prefer vendor drivers when available and avoid sharing controllers with high-rate HID.",
    },
    DriverCatalogEntry {
        driver_name: "ksthunk.sys",
        category: DriverCategory::Audio,
        label: "Windows Kernel Streaming Thunk",
        note: "Bridges 32/64-bit media apps with audio and capture drivers.",
    },
    DriverCatalogEntry {
        driver_name: "usbxhci.sys",
        category: DriverCategory::Usb,
        label: "USB 3.x Host Controller (xHCI)",
        note: "High-polling dongles, busy webcams, or USB selective suspend can cause spikes.",
    },
    DriverCatalogEntry {
        driver_name: "ucx01000.sys",
        category: DriverCategory::Usb,
        label: "Windows USB Controller Extension",
        note: "xHCI extension layer; separate high-polling mice and USB audio across root hubs.",
    },
    DriverCatalogEntry {
        driver_name: "usbhub3.sys",
        category: DriverCategory::Usb,
        label: "USB 3.x Root Hub",
        note: "Check unpowered external hubs and keep motherboard chipset drivers updated.",
    },
    DriverCatalogEntry {
        driver_name: "hidclass.sys",
        category: DriverCategory::Usb,
        label: "HID Class Driver",
        note: "Handles mice, keyboards, and USB RGB controllers; 8 kHz polling increases load.",
    },
    DriverCatalogEntry {
        driver_name: "stornvme.sys",
        category: DriverCategory::Storage,
        label: "Microsoft NVMe Storage Driver",
        note: "Check SSD firmware, temperatures, and PCIe link power management.",
    },
    DriverCatalogEntry {
        driver_name: "storport.sys",
        category: DriverCategory::Storage,
        label: "Windows Storage Port Driver",
        note: "Spikes commonly appear under heavy disk writes or with outdated controller drivers.",
    },
    DriverCatalogEntry {
        driver_name: "iastorvd.sys",
        category: DriverCategory::Storage,
        label: "Intel RST / VMD Storage Driver",
        note: "Update Intel Rapid Storage / VMD from the motherboard or laptop vendor.",
    },
    DriverCatalogEntry {
        driver_name: "ntfs.sys",
        category: DriverCategory::Storage,
        label: "Windows NTFS File System",
        note: "Peaks often coincide with search indexing, antivirus scans, or saturated disks.",
    },
    DriverCatalogEntry {
        driver_name: "acpi.sys",
        category: DriverCategory::System,
        label: "ACPI Power & Firmware Management",
        note: "Usually firmware or hardware related (BIOS/EC, thermal or battery polling).",
    },
    DriverCatalogEntry {
        driver_name: "wdf01000.sys",
        category: DriverCategory::System,
        label: "Kernel-Mode Driver Framework (WDF)",
        note: "Shared runtime; spikes usually originate from a third-party WDF device driver.",
    },
    DriverCatalogEntry {
        driver_name: "ntoskrnl.exe",
        category: DriverCategory::System,
        label: "Windows NT Kernel",
        note: "Core scheduler and interrupt dispatcher; often reflects C-state or BIOS behavior.",
    },
    DriverCatalogEntry {
        driver_name: "hal.dll",
        category: DriverCategory::System,
        label: "Hardware Abstraction Layer (HAL)",
        note: "Manages hardware timers and interrupt routing; check BIOS revision.",
    },
    DriverCatalogEntry {
        driver_name: "cls.sys",
        category: DriverCategory::System,
        label: "Common Log System Kernel Driver",
        note: "Kernel logging subsystem; persistent spikes may indicate disk contention.",
    },
    DriverCatalogEntry {
        driver_name: "clfs.sys",
        category: DriverCategory::System,
        label: "Common Log File System (CLFS)",
        note: "Transactional OS logging; brief spikes can occur during heavy disk writes.",
    },
    DriverCatalogEntry {
        driver_name: "amdppm.sys",
        category: DriverCategory::System,
        label: "AMD Processor Power Management",
        note: "CPU power-state driver; check AMD chipset drivers and AGESA BIOS version.",
    },
    DriverCatalogEntry {
        driver_name: "intelppm.sys",
        category: DriverCategory::System,
        label: "Intel Processor Power Management",
        note: "CPU power-state driver (Speed Shift / C-states); check chipset and BIOS updates.",
    },
    DriverCatalogEntry {
        driver_name: "vgk.sys",
        category: DriverCategory::AntiCheat,
        label: "Riot Vanguard Anti-Cheat",
        note: "Kernel anti-cheat driver; occasional spikes are normal when games launch.",
    },
    DriverCatalogEntry {
        driver_name: "bedaisy.sys",
        category: DriverCategory::AntiCheat,
        label: "BattlEye Anti-Cheat",
        note: "Kernel anti-cheat driver; unloads automatically when the protected game exits.",
    },
    DriverCatalogEntry {
        driver_name: "easyanticheat_eos.sys",
        category: DriverCategory::AntiCheat,
        label: "Easy Anti-Cheat (EOS)",
        note: "Kernel anti-cheat driver required while running protected titles.",
    },
    DriverCatalogEntry {
        driver_name: "faceit.sys",
        category: DriverCategory::AntiCheat,
        label: "FACEIT Anti-Cheat",
        note: "Kernel anti-cheat driver active while the FACEIT client is running.",
    },
    DriverCatalogEntry {
        driver_name: "winring0x64.sys",
        category: DriverCategory::Monitoring,
        label: "WinRing0 Low-Level Sensor Driver",
        note: "Used by monitoring and RGB utilities; frequent sensor polling can spike DPC time.",
    },
    DriverCatalogEntry {
        driver_name: "ene.sys",
        category: DriverCategory::Monitoring,
        label: "ENE RGB Controller Driver",
        note: "Motherboard/RAM RGB controller; continuous lighting updates can trigger DPC spikes.",
    },
];

/// Looks up a driver entry by filename or full NT/Windows path (case-insensitive).
pub fn lookup_driver(name: &str) -> Option<&'static DriverCatalogEntry> {
    static INDEX: OnceLock<HashMap<&'static str, &'static DriverCatalogEntry>> = OnceLock::new();
    let index = INDEX.get_or_init(|| {
        let mut map = HashMap::with_capacity(DRIVER_CATALOG.len());
        for entry in DRIVER_CATALOG {
            map.insert(entry.driver_name, entry);
        }
        map
    });

    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let basename = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    if basename.is_empty() {
        return None;
    }
    if basename.is_ascii() && basename.len() <= 128 {
        let mut stack = [0u8; 128];
        for (dst, &src) in stack.iter_mut().zip(basename.as_bytes()) {
            *dst = src.to_ascii_lowercase();
        }
        // SAFETY: every byte is ASCII, therefore valid UTF-8.
        let key = unsafe { std::str::from_utf8_unchecked(&stack[..basename.len()]) };
        return index.get(key).copied();
    }
    let lower = basename.to_ascii_lowercase();
    index.get(lower.as_str()).copied()
}
