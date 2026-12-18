//! The Windows kill switch, in the Windows Filtering Platform: what may
//! leave the computer other than through cloak's adapter.
//!
//! The filters belong to a dynamic WFP session, so Windows removes them
//! when cloak exits, even if it crashes (the adapter and its routes go at
//! the same time, so the network then works as before).
//!
//! In cloak's sublayer the heaviest matching filter decides:
//!
//! | weight | IPv4 (kill switch)          | IPv6 (block_ipv6 or kill switch) |
//! |--------|-----------------------------|----------------------------------|
//! | 15     | permit cloak itself         | permit cloak itself              |
//! | 14     | permit cloak's adapter      | permit cloak's adapter           |
//! | 13     | permit loopback             | permit loopback                  |
//! | 12     | permit DHCP (port 68 to 67) | permit link-local, multicast     |
//! | 11     | block DNS (port 53)         |                                  |
//! | 10     | permit the local network    | permit fc00::/7 (kill switch only) |
//! | 0      | block                       | block                            |

use std::io;
use std::net::Ipv4Addr;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::core::GUID;

const SUBLAYER: GUID = GUID::from_u128(0x6c0a_7e1d_2b5f_4c3a_9e8d_c10a_c10a_0001);

/// An open WFP session holding cloak's filters. Dropping it removes them.
pub struct Firewall {
    engine: HANDLE,
}

// SAFETY: the engine handle may be used and closed from any thread.
unsafe impl Send for Firewall {}
unsafe impl Sync for Firewall {}

impl Drop for Firewall {
    fn drop(&mut self) {
        // SAFETY: the handle came from FwpmEngineOpen0 and is closed once.
        unsafe { FwpmEngineClose0(self.engine) };
    }
}

fn check(what: &str, code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{what}: error {code:#x} from the Windows Filtering Platform"
        )))
    }
}

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// One condition's value, kept alive until the filter is added.
enum Value {
    U8(u8),
    U16(u16),
    U64(Box<u64>),
    V4(Box<FWP_V4_ADDR_AND_MASK>),
    V6(Box<FWP_V6_ADDR_AND_MASK>),
    Blob(*mut FWP_BYTE_BLOB),
}

struct Condition {
    field: GUID,
    value: Value,
}

impl Condition {
    fn raw(&mut self) -> FWPM_FILTER_CONDITION0 {
        let mut c = FWPM_FILTER_CONDITION0 {
            fieldKey: self.field,
            matchType: FWP_MATCH_EQUAL,
            ..Default::default()
        };
        let v = &mut c.conditionValue;
        match &mut self.value {
            Value::U8(x) => {
                v.r#type = FWP_UINT8;
                v.Anonymous.uint8 = *x;
            }
            Value::U16(x) => {
                v.r#type = FWP_UINT16;
                v.Anonymous.uint16 = *x;
            }
            Value::U64(x) => {
                v.r#type = FWP_UINT64;
                v.Anonymous.uint64 = &mut **x;
            }
            Value::V4(x) => {
                v.r#type = FWP_V4_ADDR_MASK;
                v.Anonymous.v4AddrMask = &mut **x;
            }
            Value::V6(x) => {
                v.r#type = FWP_V6_ADDR_MASK;
                v.Anonymous.v6AddrMask = &mut **x;
            }
            Value::Blob(x) => {
                v.r#type = FWP_BYTE_BLOB_TYPE;
                v.Anonymous.byteBlob = *x;
            }
        }
        c
    }
}

fn v4(addr: Ipv4Addr, prefix: u32) -> Condition {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Condition {
        field: FWPM_CONDITION_IP_REMOTE_ADDRESS,
        // WFP takes IPv4 addresses in host byte order.
        value: Value::V4(Box::new(FWP_V4_ADDR_AND_MASK {
            addr: u32::from(addr) & mask,
            mask,
        })),
    }
}

fn v6(addr: [u8; 16], prefix: u8) -> Condition {
    Condition {
        field: FWPM_CONDITION_IP_REMOTE_ADDRESS,
        value: Value::V6(Box::new(FWP_V6_ADDR_AND_MASK {
            addr,
            prefixLength: prefix,
        })),
    }
}

impl Firewall {
    fn add(
        &self,
        layer: GUID,
        name: &str,
        weight: u8,
        permit: bool,
        mut conditions: Vec<Condition>,
    ) -> io::Result<()> {
        let mut label = wide(name);
        let mut raw: Vec<FWPM_FILTER_CONDITION0> =
            conditions.iter_mut().map(Condition::raw).collect();
        let mut filter = FWPM_FILTER0 {
            layerKey: layer,
            subLayerKey: SUBLAYER,
            numFilterConditions: raw.len() as u32,
            filterCondition: if raw.is_empty() {
                ptr::null_mut()
            } else {
                raw.as_mut_ptr()
            },
            ..Default::default()
        };
        filter.displayData.name = label.as_mut_ptr();
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = weight;
        filter.action.r#type = if permit {
            FWP_ACTION_PERMIT
        } else {
            FWP_ACTION_BLOCK
        };
        let mut id = 0u64;
        // SAFETY: the filter and everything it points to (name, conditions
        // and their boxed values) live until the call returns.
        check(&format!("adding the firewall filter \"{name}\""), unsafe {
            FwpmFilterAdd0(self.engine, &filter, ptr::null_mut(), &mut id)
        })
    }
}

/// Sets up the kill switch (`kill_switch`) and the IPv6 block
/// (`block_ipv6`) for adapter `luid`.
pub fn start(luid: u64, kill_switch: bool, block_ipv6: bool) -> io::Result<Firewall> {
    let mut session = FWPM_SESSION0 {
        flags: FWPM_SESSION_FLAG_DYNAMIC,
        ..Default::default()
    };
    let mut session_name = wide("cloak-vpn");
    session.displayData.name = session_name.as_mut_ptr();
    let mut engine: HANDLE = ptr::null_mut();
    // SAFETY: valid pointers; RPC_C_AUTHN_DEFAULT is 0xffffffff.
    check("opening the firewall", unsafe {
        FwpmEngineOpen0(ptr::null(), u32::MAX, ptr::null(), &session, &mut engine)
    })?;
    let fw = Firewall { engine };

    // SAFETY: plain call on our engine.
    check("starting a firewall transaction", unsafe {
        FwpmTransactionBegin0(fw.engine, 0)
    })?;
    match fill(&fw, luid, kill_switch, block_ipv6) {
        Ok(()) => {
            check("committing the firewall rules", unsafe {
                FwpmTransactionCommit0(fw.engine)
            })?;
            Ok(fw)
        }
        Err(e) => {
            unsafe { FwpmTransactionAbort0(fw.engine) };
            Err(e)
        }
    }
}

fn fill(fw: &Firewall, luid: u64, kill_switch: bool, block_ipv6: bool) -> io::Result<()> {
    let mut sublayer_name = wide("cloak-vpn kill switch");
    let mut sublayer = FWPM_SUBLAYER0 {
        subLayerKey: SUBLAYER,
        weight: u16::MAX,
        ..Default::default()
    };
    sublayer.displayData.name = sublayer_name.as_mut_ptr();
    // SAFETY: the sublayer and its name live until the call returns.
    check("adding the firewall sublayer", unsafe {
        FwpmSubLayerAdd0(fw.engine, &sublayer, ptr::null_mut())
    })?;

    let exe = std::env::current_exe()?;
    let exe = wide(&exe.to_string_lossy());
    let mut app_id: *mut FWP_BYTE_BLOB = ptr::null_mut();
    // SAFETY: a valid wide string; the blob is freed below.
    check("identifying cloak to the firewall", unsafe {
        FwpmGetAppIdFromFileName0(exe.as_ptr(), &mut app_id)
    })?;
    let result = (|| -> io::Result<()> {
        let me = || Condition {
            field: FWPM_CONDITION_ALE_APP_ID,
            value: Value::Blob(app_id),
        };
        let adapter = || Condition {
            field: FWPM_CONDITION_IP_LOCAL_INTERFACE,
            value: Value::U64(Box::new(luid)),
        };
        let layers = [
            (FWPM_LAYER_ALE_AUTH_CONNECT_V4, kill_switch),
            (FWPM_LAYER_ALE_AUTH_CONNECT_V6, block_ipv6 || kill_switch),
        ];
        for (layer, on) in layers {
            if !on {
                continue;
            }
            fw.add(layer, "cloak itself", 15, true, vec![me()])?;
            fw.add(layer, "cloak's adapter", 14, true, vec![adapter()])?;
            fw.add(layer, "block", 0, false, Vec::new())?;
        }
        if kill_switch {
            let l = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
            fw.add(l, "loopback", 13, true, vec![v4(Ipv4Addr::LOCALHOST, 8)])?;
            fw.add(
                l,
                "DHCP",
                12,
                true,
                vec![
                    Condition {
                        field: FWPM_CONDITION_IP_PROTOCOL,
                        value: Value::U8(17),
                    },
                    Condition {
                        field: FWPM_CONDITION_IP_REMOTE_PORT,
                        value: Value::U16(67),
                    },
                    Condition {
                        field: FWPM_CONDITION_IP_LOCAL_PORT,
                        value: Value::U16(68),
                    },
                ],
            )?;
            fw.add(
                l,
                "DNS only through cloak",
                11,
                false,
                vec![Condition {
                    field: FWPM_CONDITION_IP_REMOTE_PORT,
                    value: Value::U16(53),
                }],
            )?;
            for (addr, prefix) in [
                (Ipv4Addr::new(10, 0, 0, 0), 8),
                (Ipv4Addr::new(172, 16, 0, 0), 12),
                (Ipv4Addr::new(192, 168, 0, 0), 16),
                (Ipv4Addr::new(169, 254, 0, 0), 16),
                (Ipv4Addr::new(224, 0, 0, 0), 4),
                (Ipv4Addr::BROADCAST, 32),
            ] {
                fw.add(l, "local network", 10, true, vec![v4(addr, prefix)])?;
            }
        }
        if block_ipv6 || kill_switch {
            let l = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
            let mut loopback = [0u8; 16];
            loopback[15] = 1;
            fw.add(l, "loopback", 13, true, vec![v6(loopback, 128)])?;
            let mut link_local = [0u8; 16];
            link_local[0] = 0xfe;
            link_local[1] = 0x80;
            fw.add(l, "link-local", 12, true, vec![v6(link_local, 10)])?;
            let mut multicast = [0u8; 16];
            multicast[0] = 0xff;
            fw.add(l, "multicast", 12, true, vec![v6(multicast, 8)])?;
            if !block_ipv6 {
                let mut unique_local = [0u8; 16];
                unique_local[0] = 0xfc;
                fw.add(l, "local network", 10, true, vec![v6(unique_local, 7)])?;
            }
        }
        Ok(())
    })();
    // SAFETY: allocated by FwpmGetAppIdFromFileName0; the filters that used
    // it have been added (WFP copies them).
    unsafe { FwpmFreeMemory0((&mut app_id as *mut *mut FWP_BYTE_BLOB).cast()) };
    result
}
