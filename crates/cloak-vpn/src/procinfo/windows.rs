//! Windows: the IP Helper API's TCP table carries each connection's
//! process id.

use std::net::{Ipv4Addr, SocketAddrV4};

use cloak_policy::Owner;
use windows_sys::Win32::Foundation::{CloseHandle, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

fn pid_of(local: SocketAddrV4, remote: SocketAddrV4) -> Option<u32> {
    let mut size: u32 = 64 * 1024;
    let mut buf: Vec<u64> = Vec::new(); // u64: aligned for the table
    for _ in 0..4 {
        buf.resize((size as usize).div_ceil(8), 0);
        // SAFETY: the buffer holds `size` bytes; the call fills it or says
        // how much it needs.
        let r = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if r == ERROR_INSUFFICIENT_BUFFER {
            size += 16 * 1024;
            continue;
        }
        if r != NO_ERROR {
            return None;
        }
        // SAFETY: on success the buffer starts with a MIB_TCPTABLE_OWNER_PID
        // followed by dwNumEntries rows.
        let rows = unsafe {
            let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
        };
        let addr = |a: u32| Ipv4Addr::from(a.to_ne_bytes());
        let port = |p: u32| u16::from_be(p as u16);
        return rows
            .iter()
            .find(|r| {
                addr(r.dwLocalAddr) == *local.ip()
                    && port(r.dwLocalPort) == local.port()
                    && addr(r.dwRemoteAddr) == *remote.ip()
                    && port(r.dwRemotePort) == remote.port()
            })
            .map(|r| r.dwOwningPid);
    }
    None
}

fn exe_of(pid: u32) -> Option<String> {
    // SAFETY: plain calls; the handle is closed below.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buf = vec![0u16; 32 * 1024];
    let mut len = buf.len() as u32;
    // SAFETY: the buffer holds `len` UTF-16 units.
    let ok = unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
    };
    unsafe { CloseHandle(handle) };
    (ok != 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
}

/// Everything known about the owner of the connection `local` → `remote`.
pub fn owner(local: SocketAddrV4, remote: SocketAddrV4, with_process: bool) -> Option<Owner> {
    let pid = pid_of(local, remote)?;
    Some(Owner {
        uid: super::NO_UID,
        pid: Some(pid),
        exe: if with_process { exe_of(pid) } else { None },
        ..Default::default()
    })
}

/// Every process whose executable this user may read: pid and path.
pub fn processes() -> Vec<(u32, String, Option<String>)> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    // SAFETY: a snapshot handle, closed below; the entry's size is set as
    // the API asks.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut ok = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while ok {
        let pid = entry.th32ProcessID;
        if pid != 0
            && let Some(exe) = exe_of(pid)
        {
            out.push((pid, exe, None));
        }
        ok = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    unsafe { CloseHandle(snapshot) };
    out
}
