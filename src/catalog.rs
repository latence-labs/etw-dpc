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

/// Static catalog of common Windows kernel drivers keyed by lowercase filename.
pub const DRIVER_CATALOG: &[DriverCatalogEntry] = &[
    // --- GPU & Display ---
    DriverCatalogEntry {
        driver_name: "nvlddmkm.sys",
        category: DriverCategory::Gpu,
        label: "NVIDIA Graphics Driver",
        note: "Spikes often come from outdated drivers, power-saving transitions, or legacy interrupts.",
    },
    DriverCatalogEntry {
        driver_name: "nvvhci.sys",
        category: DriverCategory::Gpu,
        label: "NVIDIA Virtual Host Controller",
        note: "NVIDIA virtual host device driver; a minimal GPU driver install often resolves spikes.",
    },
    DriverCatalogEntry {
        driver_name: "nvpcf.sys",
        category: DriverCategory::Gpu,
        label: "NVIDIA Platform Controllers & Framework",
        note: "Handles laptop Dynamic Boost / GPU power steering; update GPU and chipset packages.",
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
        driver_name: "atikmdag.sys",
        category: DriverCategory::Gpu,
        label: "AMD Legacy Radeon Graphics Driver",
        note: "Legacy AMD WDDM kernel driver; verify WHQL build and PCIe power settings.",
    },
    DriverCatalogEntry {
        driver_name: "amdfendr.sys",
        category: DriverCategory::Gpu,
        label: "AMD Crash Defender Driver",
        note: "Monitors AMD GPU resets and hangs; update Radeon Software if peaks persist.",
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
        driver_name: "igdkmdnd64.sys",
        category: DriverCategory::Gpu,
        label: "Intel Graphics Driver (Xe2 / Battlemage)",
        note: "Newer Intel Arc/Core Ultra display kernel driver; keep the graphics driver current.",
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
        driver_name: "watchdog.sys",
        category: DriverCategory::Gpu,
        label: "Windows Video Watchdog Driver",
        note: "Monitors display driver timeouts (TDR); spikes accompany GPU stalls or mode switches.",
    },
    DriverCatalogEntry {
        driver_name: "monitor.sys",
        category: DriverCategory::Gpu,
        label: "Windows Monitor Class Driver",
        note: "Handles EDID queries and display hotplug events; spikes can occur on DP/HDMI reconnects.",
    },
    DriverCatalogEntry {
        driver_name: "basicdisplay.sys",
        category: DriverCategory::Gpu,
        label: "Microsoft Basic Display Driver",
        note: "Fallback software display driver; install the vendor GPU driver if active.",
    },
    // --- Network (Stack, Wired, Wi-Fi, VPN) ---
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
        driver_name: "afd.sys",
        category: DriverCategory::Network,
        label: "Windows Ancillary Function Driver (AFD)",
        note: "Winsock kernel layer; spikes often originate from firewalls, VPNs, or heavy I/O.",
    },
    DriverCatalogEntry {
        driver_name: "netio.sys",
        category: DriverCategory::Network,
        label: "Windows Network I/O Subsystem",
        note: "Core network I/O framework shared by TCP/IP and WFP callout drivers.",
    },
    DriverCatalogEntry {
        driver_name: "fwpkclnt.sys",
        category: DriverCategory::Network,
        label: "Windows Filtering Platform (WFP) Kernel",
        note: "Used by firewalls, VPN clients, and antivirus network inspection.",
    },
    DriverCatalogEntry {
        driver_name: "wfplwfs.sys",
        category: DriverCategory::Network,
        label: "WFP Native MAC Layer Filter",
        note: "Lightweight network filter driver; spikes correlate with third-party firewall/VPN rules.",
    },
    DriverCatalogEntry {
        driver_name: "nwifi.sys",
        category: DriverCategory::Network,
        label: "Windows Native Wi-Fi Filter Driver",
        note: "Handles 802.11 MAC processing; background SSID scans can produce periodic DPC peaks.",
    },
    DriverCatalogEntry {
        driver_name: "vwififlt.sys",
        category: DriverCategory::Network,
        label: "Virtual Wi-Fi Filter Driver",
        note: "Supports Wi-Fi Direct and mobile hotspot features layered over wireless adapters.",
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
        driver_name: "rtwlane602.sys",
        category: DriverCategory::Network,
        label: "Realtek Wi-Fi 6E/7 PCIe Driver",
        note: "Update from the motherboard or laptop vendor and verify WLAN power-saving options.",
    },
    DriverCatalogEntry {
        driver_name: "netwtw08.sys",
        category: DriverCategory::Network,
        label: "Intel Wi-Fi Driver (9000 / AC Series)",
        note: "Older Intel wireless adapter driver; update to the latest supported Intel PROSet build.",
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
        driver_name: "mtkwl1.sys",
        category: DriverCategory::Network,
        label: "MediaTek Wi-Fi 7 PCIe Driver",
        note: "Wi-Fi 7 kernel driver (MT7925/MT7927); keep motherboard WLAN drivers updated.",
    },
    DriverCatalogEntry {
        driver_name: "qcwlan64.sys",
        category: DriverCategory::Network,
        label: "Qualcomm FastConnect Wi-Fi Driver",
        note: "Qualcomm WCN685x/WCN785x wireless driver; check vendor updates and roaming settings.",
    },
    DriverCatalogEntry {
        driver_name: "qcamain10x64.sys",
        category: DriverCategory::Network,
        label: "Qualcomm Atheros Wireless Driver",
        note: "Atheros Wi-Fi driver; background scans and power saving can elevate DPC latency.",
    },
    DriverCatalogEntry {
        driver_name: "bcmdhd64.sys",
        category: DriverCategory::Network,
        label: "Broadcom Wireless LAN Driver",
        note: "Broadcom 802.11 adapter driver; check vendor updates and power-management settings.",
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
        driver_name: "rtux64w10.sys",
        category: DriverCategory::Network,
        label: "Realtek USB Ethernet Driver",
        note: "USB-to-Ethernet adapter driver; check USB selective suspend and EEE settings.",
    },
    DriverCatalogEntry {
        driver_name: "e1d68x64.sys",
        category: DriverCategory::Network,
        label: "Intel I219-V Ethernet Driver",
        note: "Check EEE/Ultra Low Power settings and update the Intel wired driver.",
    },
    DriverCatalogEntry {
        driver_name: "e1r68x64.sys",
        category: DriverCategory::Network,
        label: "Intel I211 / I350 Gigabit Ethernet Driver",
        note: "Intel wired NDIS driver; check interrupt moderation and EEE settings.",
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
        driver_name: "aqnic650.sys",
        category: DriverCategory::Network,
        label: "Marvell / Aquantia 10GbE Driver",
        note: "Multi-gigabit Ethernet driver; verify firmware and interrupt coalescing settings.",
    },
    DriverCatalogEntry {
        driver_name: "kfeco10x64.sys",
        category: DriverCategory::Network,
        label: "Killer Network Driver",
        note: "Control center packet filtering adds overhead; prefer the standalone INF driver.",
    },
    DriverCatalogEntry {
        driver_name: "wintun.sys",
        category: DriverCategory::Network,
        label: "Wintun Layer-3 VPN Tunnel Driver",
        note: "Used by WireGuard and modern VPN clients; spikes scale with encrypted throughput.",
    },
    DriverCatalogEntry {
        driver_name: "tap0901.sys",
        category: DriverCategory::Network,
        label: "OpenVPN TAP Virtual Network Adapter",
        note: "Legacy Layer-2 virtual adapter; Wintun/DCO typically exhibits lower DPC overhead.",
    },
    // --- Audio (Onboard, HDMI, USB DAC / ASIO) ---
    DriverCatalogEntry {
        driver_name: "hdaudbus.sys",
        category: DriverCategory::Audio,
        label: "High Definition Audio Bus",
        note: "Drives onboard and HDMI/DP audio controllers; disable unused HDMI audio endpoints.",
    },
    DriverCatalogEntry {
        driver_name: "hdaudio.sys",
        category: DriverCategory::Audio,
        label: "Microsoft HD Audio Function Driver",
        note: "Generic Windows HD Audio driver for onboard codecs and display audio.",
    },
    DriverCatalogEntry {
        driver_name: "portcls.sys",
        category: DriverCategory::Audio,
        label: "Windows Audio Port Class Driver",
        note: "Audio kernel class driver; high peaks can cause audible dropouts or crackling.",
    },
    DriverCatalogEntry {
        driver_name: "drmk.sys",
        category: DriverCategory::Audio,
        label: "Windows Kernel DRM Audio Driver",
        note: "Companion to portcls.sys for protected audio streams.",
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
        driver_name: "nvhda64v.sys",
        category: DriverCategory::Audio,
        label: "NVIDIA HDMI / DisplayPort Audio Driver",
        note: "GPU display audio driver; disable unused monitor audio devices if spikes occur.",
    },
    DriverCatalogEntry {
        driver_name: "nvvad64v.sys",
        category: DriverCategory::Audio,
        label: "NVIDIA Virtual Audio Device",
        note: "Virtual audio driver installed with NVIDIA Broadcast/ShadowPlay components.",
    },
    DriverCatalogEntry {
        driver_name: "intcaudiobus.sys",
        category: DriverCategory::Audio,
        label: "Intel Smart Sound Technology Audio Bus",
        note: "Intel SST DSP audio bus on laptops; check OEM BIOS and SST driver updates.",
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
        driver_name: "ks.sys",
        category: DriverCategory::Audio,
        label: "Windows Kernel Streaming Driver",
        note: "Core audio/video streaming infrastructure used by audio interfaces and capture cards.",
    },
    DriverCatalogEntry {
        driver_name: "focusriteusbaudio.sys",
        category: DriverCategory::Audio,
        label: "Focusrite USB Audio / ASIO Driver",
        note: "Scarlett/Clarett USB audio driver; check buffer size and dedicated USB root port.",
    },
    DriverCatalogEntry {
        driver_name: "rusbaudio.sys",
        category: DriverCategory::Audio,
        label: "Thesycon / OEM USB Audio Class 2.0 Driver",
        note: "Common low-latency ASIO USB DAC driver; avoid USB hubs shared with high-rate HID.",
    },
    DriverCatalogEntry {
        driver_name: "steinbergusb.sys",
        category: DriverCategory::Audio,
        label: "Steinberg / Yamaha USB Audio Driver",
        note: "ASIO USB interface driver; verify sample rate alignment and USB power settings.",
    },
    DriverCatalogEntry {
        driver_name: "cthda.sys",
        category: DriverCategory::Audio,
        label: "Creative Sound Blaster HD Audio Driver",
        note: "Creative PCIe/onboard sound card driver; check vendor updates and DSP effects.",
    },
    DriverCatalogEntry {
        driver_name: "vbaudio_cable64_win7.sys",
        category: DriverCategory::Audio,
        label: "VB-Audio Virtual Cable Driver",
        note: "Virtual audio routing driver; mismatched sample rates can increase kernel audio load.",
    },
    DriverCatalogEntry {
        driver_name: "steelseries_sonar_vad.sys",
        category: DriverCategory::Audio,
        label: "SteelSeries Sonar Virtual Audio Driver",
        note: "Virtual DSP routing driver; test with Sonar disabled if audio DPC peaks appear.",
    },
    // --- USB, HID & Bluetooth ---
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
        driver_name: "usbccgp.sys",
        category: DriverCategory::Usb,
        label: "USB Composite Generic Parent Driver",
        note: "Manages multi-interface USB devices (headsets with HID buttons, dongles, webcams).",
    },
    DriverCatalogEntry {
        driver_name: "hidclass.sys",
        category: DriverCategory::Usb,
        label: "HID Class Driver",
        note: "Handles mice, keyboards, and USB RGB controllers; 8 kHz polling increases load.",
    },
    DriverCatalogEntry {
        driver_name: "hidusb.sys",
        category: DriverCategory::Usb,
        label: "USB HID Miniport Driver",
        note: "Transports USB HID reports; high polling rates increase interrupt frequency.",
    },
    DriverCatalogEntry {
        driver_name: "mouclass.sys",
        category: DriverCategory::Usb,
        label: "Mouse Class Driver",
        note: "Processes pointer input packets; elevated activity is expected with 4-8 kHz mice.",
    },
    DriverCatalogEntry {
        driver_name: "mouhid.sys",
        category: DriverCategory::Usb,
        label: "HID Mouse Filter Driver",
        note: "Translates HID mouse reports into Windows input events.",
    },
    DriverCatalogEntry {
        driver_name: "kbdclass.sys",
        category: DriverCategory::Usb,
        label: "Keyboard Class Driver",
        note: "Processes keyboard input packets; check rapid-trigger/high-polling firmware if spiking.",
    },
    DriverCatalogEntry {
        driver_name: "kbdhid.sys",
        category: DriverCategory::Usb,
        label: "HID Keyboard Filter Driver",
        note: "Translates USB/Bluetooth HID keyboard reports into OS input events.",
    },
    DriverCatalogEntry {
        driver_name: "i8042prt.sys",
        category: DriverCategory::Usb,
        label: "PS/2 Keyboard & Mouse Port Driver",
        note: "Legacy PS/2 and laptop internal keyboard/touchpad controller.",
    },
    DriverCatalogEntry {
        driver_name: "bthport.sys",
        category: DriverCategory::Usb,
        label: "Windows Bluetooth Port Driver",
        note: "Core Bluetooth stack; periodic device discovery or reconnects can trigger DPC peaks.",
    },
    DriverCatalogEntry {
        driver_name: "ibtusb.sys",
        category: DriverCategory::Usb,
        label: "Intel Wireless Bluetooth Driver",
        note: "Intel USB Bluetooth adapter driver; update alongside Intel Wi-Fi drivers.",
    },
    // --- Storage & Filesystem ---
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
        driver_name: "storahci.sys",
        category: DriverCategory::Storage,
        label: "Microsoft Standard SATA AHCI Driver",
        note: "SATA controller driver; check drive health and Link Power Management (HIPM/DIPM).",
    },
    DriverCatalogEntry {
        driver_name: "iastorvd.sys",
        category: DriverCategory::Storage,
        label: "Intel RST / VMD Storage Driver",
        note: "Update Intel Rapid Storage / VMD from the motherboard or laptop vendor.",
    },
    DriverCatalogEntry {
        driver_name: "iastorac.sys",
        category: DriverCategory::Storage,
        label: "Intel Rapid Storage Technology Driver",
        note: "Legacy Intel SATA/RAID driver; verify RST updates and link power management.",
    },
    DriverCatalogEntry {
        driver_name: "secnvme.sys",
        category: DriverCategory::Storage,
        label: "Samsung NVMe Controller Driver",
        note: "Vendor NVMe driver for older Samsung SSDs; verify SSD firmware and thermal throttling.",
    },
    DriverCatalogEntry {
        driver_name: "rcraid.sys",
        category: DriverCategory::Storage,
        label: "AMD RAIDXpert2 Storage Driver",
        note: "AMD RAID controller driver; update AMD chipset/RAID packages if spikes occur.",
    },
    DriverCatalogEntry {
        driver_name: "ntfs.sys",
        category: DriverCategory::Storage,
        label: "Windows NTFS File System",
        note: "Peaks often coincide with search indexing, antivirus scans, or saturated disks.",
    },
    DriverCatalogEntry {
        driver_name: "fltmgr.sys",
        category: DriverCategory::Storage,
        label: "Windows Filesystem Filter Manager",
        note: "Hosts antivirus, cloud sync, and encryption minifilters; inspect attached filters.",
    },
    DriverCatalogEntry {
        driver_name: "wdfilter.sys",
        category: DriverCategory::Storage,
        label: "Microsoft Defender Filesystem Filter",
        note: "Real-time antivirus I/O filter; peaks occur during large archive or build scans.",
    },
    DriverCatalogEntry {
        driver_name: "classpnp.sys",
        category: DriverCategory::Storage,
        label: "SCSI / Storage Class PnP Driver",
        note: "Common storage class layer; elevated peaks often reflect drive retries or I/O queues.",
    },
    DriverCatalogEntry {
        driver_name: "disk.sys",
        category: DriverCategory::Storage,
        label: "Windows Disk Class Driver",
        note: "Block-level disk driver; check SMART status if latency spikes on idle drives.",
    },
    DriverCatalogEntry {
        driver_name: "volsnap.sys",
        category: DriverCategory::Storage,
        label: "Volume Shadow Copy Driver",
        note: "Active during restore point creation and system backups.",
    },
    // --- System, Firmware, Power & Virtualization ---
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
        driver_name: "pci.sys",
        category: DriverCategory::System,
        label: "PCI Express Bus Driver",
        note: "Manages PCIe enumeration, MSI/MSI-X routing, and ASPM power transitions.",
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
        driver_name: "dptf_cpu.sys",
        category: DriverCategory::System,
        label: "Intel Dynamic Tuning (DPTF) CPU Driver",
        note: "Laptop thermal/power throttling driver; firmware and DPTF updates reduce polling spikes.",
    },
    DriverCatalogEntry {
        driver_name: "esif_lf.sys",
        category: DriverCategory::System,
        label: "Intel Innovation Platform Framework (IPF)",
        note: "Manages laptop thermal and power policies; check OEM chipset/IPF updates.",
    },
    DriverCatalogEntry {
        driver_name: "amdpsp.sys",
        category: DriverCategory::System,
        label: "AMD Platform Security Processor Driver",
        note: "Interfaces with AMD fTPM/PSP; older AGESA BIOS versions had known fTPM stutter.",
    },
    DriverCatalogEntry {
        driver_name: "tpm.sys",
        category: DriverCategory::System,
        label: "Trusted Platform Module (TPM) Driver",
        note: "Hardware/firmware TPM interface; verify BIOS firmware if periodic spikes occur.",
    },
    DriverCatalogEntry {
        driver_name: "win32kbase.sys",
        category: DriverCategory::System,
        label: "Windows Win32k Base Subsystem",
        note: "Core windowing and input subsystem in kernel mode.",
    },
    DriverCatalogEntry {
        driver_name: "win32kfull.sys",
        category: DriverCategory::System,
        label: "Windows Win32k Full Subsystem",
        note: "Handles desktop compositing, GDI, and raw input dispatch.",
    },
    DriverCatalogEntry {
        driver_name: "ci.dll",
        category: DriverCategory::System,
        label: "Windows Code Integrity Module",
        note: "Verifies driver and binary signatures (HVCI/VBS); peaks can happen during module loads.",
    },
    DriverCatalogEntry {
        driver_name: "cng.sys",
        category: DriverCategory::System,
        label: "Windows Cryptography Next Generation",
        note: "Kernel cryptographic primitives used by TLS, BitLocker, and code signing.",
    },
    DriverCatalogEntry {
        driver_name: "vmbusr.sys",
        category: DriverCategory::System,
        label: "Hyper-V VMBus Root Driver",
        note: "Active when Hyper-V, WSL2, or VBS/HVCI virtualization is enabled.",
    },
    // --- Anti-Cheat ---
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
        driver_name: "easyanticheat.sys",
        category: DriverCategory::AntiCheat,
        label: "Easy Anti-Cheat (Legacy)",
        note: "Legacy kernel anti-cheat driver active during protected game sessions.",
    },
    DriverCatalogEntry {
        driver_name: "faceit.sys",
        category: DriverCategory::AntiCheat,
        label: "FACEIT Anti-Cheat",
        note: "Kernel anti-cheat driver active while the FACEIT client is running.",
    },
    DriverCatalogEntry {
        driver_name: "eaanticheat.sys",
        category: DriverCategory::AntiCheat,
        label: "EA Javelin Anti-Cheat",
        note: "Kernel anti-cheat driver used by EA titles; active during protected game sessions.",
    },
    DriverCatalogEntry {
        driver_name: "randgrid.sys",
        category: DriverCategory::AntiCheat,
        label: "RICOCHET Anti-Cheat",
        note: "Kernel anti-cheat driver active during protected Call of Duty sessions.",
    },
    DriverCatalogEntry {
        driver_name: "ace-base.sys",
        category: DriverCategory::AntiCheat,
        label: "Anti-Cheat Expert (ACE)",
        note: "Kernel anti-cheat driver loaded by ACE-protected titles.",
    },
    // --- Monitoring, Sensors & RGB ---
    DriverCatalogEntry {
        driver_name: "winring0x64.sys",
        category: DriverCategory::Monitoring,
        label: "WinRing0 Low-Level Sensor Driver",
        note: "Used by monitoring and RGB utilities; frequent sensor polling can spike DPC time.",
    },
    DriverCatalogEntry {
        driver_name: "pawnio.sys",
        category: DriverCategory::Monitoring,
        label: "PawnIO Hardware Access Driver",
        note: "Signed low-level sensor driver used by modern hardware monitors; check polling rate.",
    },
    DriverCatalogEntry {
        driver_name: "hwinfo64a.sys",
        category: DriverCategory::Monitoring,
        label: "HWiNFO64 Sensor Driver",
        note: "Hardware monitoring driver; very short sensor polling intervals can raise DPC peaks.",
    },
    DriverCatalogEntry {
        driver_name: "ene.sys",
        category: DriverCategory::Monitoring,
        label: "ENE RGB Controller Driver",
        note: "Motherboard/RAM RGB controller; continuous lighting updates can trigger DPC spikes.",
    },
    DriverCatalogEntry {
        driver_name: "asio3.sys",
        category: DriverCategory::Monitoring,
        label: "ASUS System I/O Driver (AsIO3)",
        note: "ASUS motherboard monitoring/utility driver; check Armoury Crate / AI Suite polling.",
    },
    DriverCatalogEntry {
        driver_name: "rtcore64.sys",
        category: DriverCategory::Monitoring,
        label: "RivaTuner / MSI Afterburner Driver",
        note: "Low-level GPU/sensor access driver; GPU power/voltage polling can trigger brief spikes.",
    },
    DriverCatalogEntry {
        driver_name: "corsairvbusdriver.sys",
        category: DriverCategory::Monitoring,
        label: "Corsair iCUE Virtual Bus Driver",
        note: "Peripheral/RGB driver installed with iCUE; test without background sensor polling.",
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
