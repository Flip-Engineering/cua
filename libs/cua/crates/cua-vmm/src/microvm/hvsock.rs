//! Host side of the Linux microVM init's AF_VSOCK port on Windows.

use std::io;
use std::os::windows::io::{AsRawSocket, FromRawSocket, IntoRawSocket, OwnedSocket};
use std::sync::OnceLock;

use windows_sys::Win32::Networking::WinSock::*;
use windows_sys::core::GUID;

use crate::{Result, VmmError};

const AF_HYPERV: u16 = 34;
const HV_PROTOCOL_RAW: i32 = 1;
const VSOCK_SERVICE_TEMPLATE: u128 = 0x00000000_facb_11e6_bd58_64006a7986d3;
const CONNECT_TIMEOUT_MS: i32 = 1_800;

// The Windows SDK's SOCKADDR_HV. Linux vsock ports use the first 32 bits
// of the service GUID while the remaining bytes are the fixed template.
#[repr(C)]
struct HyperVAddress {
    family: u16,
    reserved: u16,
    vm_id: GUID,
    service_id: GUID,
}

fn guid(id: &str) -> Result<GUID> {
    let id = id
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(id);
    let raw = id.replace('-', "");
    let value = u128::from_str_radix(&raw, 16)
        .ok()
        .filter(|v| *v != 0 && raw.len() == 32)
        .ok_or_else(|| VmmError::invalid("invalid Hyper-V VM RuntimeId"))?;
    Ok(GUID::from_u128(value))
}

impl HyperVAddress {
    fn new(runtime_id: &str, port: u32) -> Result<Self> {
        Ok(Self {
            family: AF_HYPERV,
            reserved: 0,
            vm_id: guid(runtime_id)?,
            service_id: GUID::from_u128((u128::from(port) << 96) | VSOCK_SERVICE_TEMPLATE),
        })
    }
}

pub(super) async fn connect(runtime_id: &str, port: u32) -> Result<tokio::net::TcpStream> {
    let addr = HyperVAddress::new(runtime_id, port)?;
    let socket = tokio::task::spawn_blocking(move || connect_socket(&addr))
        .await
        .map_err(|e| VmmError::other(format!("Hyper-V socket connect task: {e}")))??;
    // SAFETY: this transfers ownership of a nonblocking, overlapped Winsock
    // stream. Read and write use Winsock stream operations regardless of family.
    let stream = unsafe { std::net::TcpStream::from_raw_socket(socket.into_raw_socket()) };
    Ok(tokio::net::TcpStream::from_std(stream)?)
}

fn connect_socket(addr: &HyperVAddress) -> io::Result<OwnedSocket> {
    static WINSOCK: OnceLock<std::result::Result<(), i32>> = OnceLock::new();
    if let Err(code) = *WINSOCK.get_or_init(|| {
        // SAFETY: WSAStartup fills the WSADATA output. Keep one reference
        // for process lifetime so the async stream has a live provider.
        let mut data: WSADATA = unsafe { std::mem::zeroed() };
        let result = unsafe { WSAStartup(0x0202, &mut data) };
        if result == 0 { Ok(()) } else { Err(result) }
    }) {
        return Err(io::Error::from_raw_os_error(code));
    }
    // SAFETY: AF_HYPERV uses stream sockets with protocol HV_PROTOCOL_RAW.
    let raw = unsafe {
        WSASocketW(
            i32::from(AF_HYPERV),
            SOCK_STREAM,
            HV_PROTOCOL_RAW,
            std::ptr::null(),
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if raw == INVALID_SOCKET {
        return Err(last_error());
    }
    // SAFETY: this handle is new and ownership belongs to the caller.
    let socket = unsafe { OwnedSocket::from_raw_socket(raw as _) };
    let raw = socket.as_raw_socket() as SOCKET;
    let mut nonblocking = 1;
    // SAFETY: the socket is live and ioctlsocket reads the supplied flag.
    if unsafe { ioctlsocket(raw, FIONBIO, &mut nonblocking) } == SOCKET_ERROR {
        return Err(last_error());
    }
    // SAFETY: Winsock accepts the SDK address layout for AF_HYPERV.
    if unsafe {
        windows_sys::Win32::Networking::WinSock::connect(
            raw,
            std::ptr::from_ref(addr).cast(),
            std::mem::size_of_val(addr) as i32,
        )
    } == 0
    {
        return Ok(socket);
    }
    let error = last_error();
    if !matches!(error.raw_os_error(), Some(WSAEWOULDBLOCK | WSAEINPROGRESS)) {
        return Err(error);
    }
    let mut poll = WSAPOLLFD {
        fd: raw,
        events: POLLWRNORM,
        revents: 0,
    };
    // SAFETY: one writable poll descriptor and a finite timeout.
    match unsafe { WSAPoll(&mut poll, 1, CONNECT_TIMEOUT_MS) } {
        0 => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Hyper-V socket connect timed out",
            ));
        }
        SOCKET_ERROR => return Err(last_error()),
        _ => {}
    }
    let mut code = 0i32;
    let mut size = std::mem::size_of_val(&code) as i32;
    // SAFETY: the out buffer is one int, as required by getsockopt(SO_ERROR).
    if unsafe {
        getsockopt(
            raw,
            SOL_SOCKET,
            SO_ERROR,
            std::ptr::from_mut(&mut code).cast(),
            &mut size,
        )
    } == SOCKET_ERROR
    {
        return Err(last_error());
    }
    if code == 0 {
        Ok(socket)
    } else {
        Err(io::Error::from_raw_os_error(code))
    }
}

fn last_error() -> io::Error {
    // SAFETY: reads this thread's error from the immediately preceding Winsock call.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hvsocket_connects_to_the_linux_port_in_the_vm_runtime_guid() {
        let addr = HyperVAddress::new("{11111111-2222-3333-4444-555555555555}", 1024).unwrap();
        assert_eq!(std::mem::size_of_val(&addr), 36);
        assert_eq!(addr.vm_id.data1, 0x11111111);
        assert_eq!(addr.vm_id.data2, 0x2222);
        assert_eq!(addr.service_id.data1, 1024);
        assert_eq!(addr.service_id.data2, 0xfacb);
        assert_eq!(addr.service_id.data3, 0x11e6);
        assert_eq!(
            addr.service_id.data4,
            [0xbd, 0x58, 0x64, 0, 0x6a, 0x79, 0x86, 0xd3]
        );
        assert!(matches!(
            HyperVAddress::new("00000000-0000-0000-0000-000000000000", 1024),
            Err(VmmError::Invalid(_))
        ));
    }
}
