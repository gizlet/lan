//! Cross-platform TUN abstraction (`MTU = 1150`, pure IPv4 `10.199.n.x/24`).
//!
//! - Linux: creates `gizlet-lan0` (a client) or `gizlet-lan<n>` (the host of `10.199.n.0/24`) with
//!   `IFF_BROADCAST | IFF_MULTICAST` and broadcast address `10.199.n.255`.
//! - macOS: creates `utunN` with automatic route association; caller rewrites incoming broadcasts
//!   to local unicast `10.199.n.k` because macOS `utun` is `IFF_POINTOPOINT`.
//! - Windows: loads `wintun.dll` from an explicit verified path (or beside the binary), names the
//!   adapter `Gizlet LAN` (a client) or `Gizlet LAN <n>` (a host), and marks its network profile as
//!   `Private` via COM `INetworkListManager` so Windows Firewall permits LAN game discovery &
//!   broadcasts.
//! - Testing: `ChannelTun` provides an in-memory TUN pair for deterministic real-Iroh tests.

use std::io;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::{Mutex, mpsc};
use tracing::info;
#[cfg(target_os = "windows")]
use tracing::warn;

use crate::protocol::{LAN_MTU, LanNet};

/// Linux interface / Windows adapter name of a client's TUN.
#[cfg(target_os = "windows")]
pub const CLIENT_TUN_NAME: &str = "Gizlet LAN";
/// Linux interface / Windows adapter name of a client's TUN.
#[cfg(not(target_os = "windows"))]
pub const CLIENT_TUN_NAME: &str = "gizlet-lan0";

/// Interface name of the TUN a host opens for `net`, so several hosts on one computer never
/// share a name: `gizlet-lan<n>` on Linux, `Gizlet LAN <n>` on Windows. macOS numbers `utun`
/// interfaces itself.
pub fn host_tun_name(net: LanNet) -> String {
    if cfg!(target_os = "windows") {
        format!("Gizlet LAN {}", net.n())
    } else {
        format!("gizlet-lan{}", net.n())
    }
}

#[derive(Debug, Clone)]
pub struct TunConfig {
    /// This side's address; the interface gets `<ipv4>/24`.
    pub ipv4: Ipv4Addr,
    pub mtu: u16,
    pub wintun_path: Option<PathBuf>,
    /// Interface (Linux) or adapter (Windows) name; ignored on macOS. Defaults to
    /// [`CLIENT_TUN_NAME`].
    pub name: Option<String>,
}

impl TunConfig {
    pub fn new(ipv4: Ipv4Addr) -> Self {
        Self {
            ipv4,
            mtu: LAN_MTU,
            wintun_path: None,
            name: None,
        }
    }

    /// The broadcast address of `<ipv4>/24`.
    pub fn broadcast(&self) -> Ipv4Addr {
        let o = self.ipv4.octets();
        Ipv4Addr::new(o[0], o[1], o[2], 255)
    }
}

pub enum TunDevice {
    System {
        dev: Arc<tun_rs::AsyncDevice>,
        name: String,
    },
    Channel {
        name: String,
        rx: Mutex<mpsc::Receiver<Bytes>>,
        tx: mpsc::Sender<Bytes>,
    },
}

impl TunDevice {
    pub fn open_system(cfg: &TunConfig) -> io::Result<Self> {
        let mut builder = tun_rs::DeviceBuilder::new().ipv4(cfg.ipv4, 24, None);

        #[cfg(not(target_os = "windows"))]
        {
            builder = builder.mtu(cfg.mtu);
        }

        #[cfg(target_os = "linux")]
        {
            builder = builder.name(cfg.name.as_deref().unwrap_or(CLIENT_TUN_NAME));
        }

        #[cfg(target_os = "macos")]
        {
            builder = builder.associate_route(true);
        }

        #[cfg(target_os = "windows")]
        {
            // Pure IPv4 TUN with MTU 1150: `DeviceBuilder::mtu` also calls `set_mtu_v6` on
            // Windows, which rejects values below IPv6's 1280-byte minimum with
            // ERROR_INVALID_PARAMETER (os error 87).
            builder = builder
                .mtu_v4(cfg.mtu)
                .name(cfg.name.as_deref().unwrap_or(CLIENT_TUN_NAME))
                .description("Gizlet Virtual LAN");
            if let Some(path) = &cfg.wintun_path {
                builder = builder.wintun_file(path.to_string_lossy().into_owned());
            } else if let Ok(exe) = std::env::current_exe()
                && let Some(dir) = exe.parent()
            {
                let beside = dir.join("wintun.dll");
                if beside.exists() {
                    builder = builder.wintun_file(beside.to_string_lossy().into_owned());
                }
            }
        }

        let dev = builder.build_async()?;
        let name = dev
            .name()
            .unwrap_or_else(|_| cfg.name.clone().unwrap_or_else(|| CLIENT_TUN_NAME.into()));

        #[cfg(target_os = "linux")]
        configure_linux_flags(&name, cfg.broadcast());

        #[cfg(target_os = "windows")]
        configure_windows_private_profile(&name);

        info!(iface = %name, ipv4 = %cfg.ipv4, mtu = cfg.mtu, "opened TUN interface");
        Ok(Self::System {
            dev: Arc::new(dev),
            name,
        })
    }

    /// Create an in-memory TUN pair for unit & integration tests.
    /// Returns `(device, to_tun_sender, from_tun_receiver)`:
    /// - Sending to `to_tun_sender` simulates the OS writing a packet out of the TUN (read by `device.recv`).
    /// - Reading from `from_tun_receiver` receives packets written into the TUN by `device.send`.
    pub fn channel_pair(
        name: impl Into<String>,
    ) -> (Self, mpsc::Sender<Bytes>, mpsc::Receiver<Bytes>) {
        let (os_out_tx, dev_rx) = mpsc::channel(256);
        let (dev_tx, os_in_rx) = mpsc::channel(256);
        (
            Self::Channel {
                name: name.into(),
                rx: Mutex::new(dev_rx),
                tx: dev_tx,
            },
            os_out_tx,
            os_in_rx,
        )
    }

    pub fn name(&self) -> &str {
        match self {
            Self::System { name, .. } | Self::Channel { name, .. } => name,
        }
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::System { dev, .. } => dev.recv(buf).await,
            Self::Channel { rx, .. } => {
                let mut guard = rx.lock().await;
                match guard.recv().await {
                    Some(pkt) => {
                        let n = pkt.len().min(buf.len());
                        buf[..n].copy_from_slice(&pkt[..n]);
                        Ok(n)
                    }
                    None => Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "channel tun closed",
                    )),
                }
            }
        }
    }

    pub async fn send(&self, pkt: &[u8]) -> io::Result<usize> {
        match self {
            Self::System { dev, .. } => dev.send(pkt).await,
            Self::Channel { tx, .. } => tx
                .send(Bytes::copy_from_slice(pkt))
                .await
                .map(|_| pkt.len())
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "channel tun closed")),
        }
    }
}

/// Ensure Linux TUN interface has `IFF_BROADCAST | IFF_MULTICAST` and `brd 10.199.n.255` enabled.
#[cfg(target_os = "linux")]
fn configure_linux_flags(ifname: &str, broadcast: Ipv4Addr) {
    use std::ffi::CString;
    let Ok(cname) = CString::new(ifname) else {
        return;
    };
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if fd < 0 {
            return;
        }
        let mut ifr: libc::ifreq = std::mem::zeroed();
        let bytes = cname.as_bytes_with_nul();
        let copy_len = bytes.len().min(ifr.ifr_name.len());
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr() as *const libc::c_char,
            ifr.ifr_name.as_mut_ptr(),
            copy_len,
        );

        if libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut ifr) == 0 {
            ifr.ifr_ifru.ifru_flags |=
                (libc::IFF_UP | libc::IFF_RUNNING | libc::IFF_BROADCAST | libc::IFF_MULTICAST)
                    as i16;
            let _ = libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &ifr);
        }
        // Set the IPv4 broadcast address to 10.199.n.255.
        let mut sin: libc::sockaddr_in = std::mem::zeroed();
        sin.sin_family = libc::AF_INET as u16;
        sin.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(broadcast.octets()),
        };
        std::ptr::copy_nonoverlapping(
            &sin as *const libc::sockaddr_in as *const u8,
            &mut ifr.ifr_ifru.ifru_broadaddr as *mut libc::sockaddr as *mut u8,
            std::mem::size_of::<libc::sockaddr_in>(),
        );
        let _ = libc::ioctl(fd, libc::SIOCSIFBRDADDR as _, &ifr);
        libc::close(fd);
    }
}

/// Set Windows Wintun adapter's network profile to `Private` (`NLM_NETWORK_CATEGORY_PRIVATE`) via
/// COM `INetworkListManager` so Windows Firewall does not drop inbound LAN game discovery & traffic.
#[cfg(target_os = "windows")]
fn configure_windows_private_profile(adapter_name: &str) {
    use windows::Win32::Networking::NetworkListManager::{
        INetworkListManager, NLM_ENUM_NETWORK_CONNECTED, NLM_NETWORK_CATEGORY_PRIVATE,
        NetworkListManager,
    };
    use windows::Win32::System::Com::{
        CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
    };

    let target = adapter_name.to_lowercase();
    std::thread::spawn(move || {
        // Windows NLA can take a moment to register a freshly created Wintun interface.
        for attempt in 0..8 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(400));
            }
            unsafe {
                let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
                let should_uninit = hr.is_ok();
                let res = (|| -> windows::core::Result<bool> {
                    let mgr: INetworkListManager =
                        CoCreateInstance(&NetworkListManager, None, CLSCTX_ALL)?;
                    let networks = mgr.GetNetworks(NLM_ENUM_NETWORK_CONNECTED)?;
                    let mut updated = false;
                    loop {
                        let mut arr = [None];
                        let mut fetched = 0u32;
                        networks.Next(&mut arr, Some(&mut fetched))?;
                        if fetched == 0 {
                            break;
                        }
                        if let Some(net) = arr[0].take() {
                            let name = net.GetName()?.to_string().to_lowercase();
                            let desc = net.GetDescription()?.to_string().to_lowercase();
                            if name.contains(&target)
                                || name.contains("gizlet")
                                || desc.contains("gizlet")
                                || desc.contains("wintun")
                            {
                                net.SetCategory(NLM_NETWORK_CATEGORY_PRIVATE)?;
                                updated = true;
                            }
                        }
                    }
                    Ok(updated)
                })();
                if should_uninit {
                    CoUninitialize();
                }
                match res {
                    Ok(true) => {
                        info!("marked Windows Wintun adapter network category as Private");
                        return;
                    }
                    Ok(false) => continue,
                    Err(e) => {
                        warn!("failed to set Private network category on attempt {attempt}: {e}");
                    }
                }
            }
        }
        warn!("could not find Gizlet LAN adapter in NetworkListManager to mark Private");
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_name_their_interfaces_by_subnet_and_compute_broadcast() {
        let name = host_tun_name(LanNet::new(12));
        if cfg!(target_os = "windows") {
            assert_eq!(name, "Gizlet LAN 12");
        } else {
            assert_eq!(name, "gizlet-lan12");
        }
        // Linux interface names are at most 15 bytes.
        assert!(host_tun_name(LanNet::new(255)).len() <= 15);
        assert_ne!(host_tun_name(LanNet::new(1)), CLIENT_TUN_NAME);

        let cfg = TunConfig::new(Ipv4Addr::new(10, 199, 7, 1));
        assert_eq!(cfg.broadcast(), Ipv4Addr::new(10, 199, 7, 255));
        assert_eq!(cfg.name, None);
    }
}
