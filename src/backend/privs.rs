//! Giving up root once the sockets are open. An open raw socket keeps
//! working without privileges, so parsing replies from the network and
//! reverse DNS run as a normal user.

use std::ffi::CString;
use std::io;

use crate::error::{Error, Result};

pub fn drop_root() -> Result<()> {
    // SAFETY: plain syscall
    if unsafe { libc::geteuid() } != 0 {
        // not root, but `setcap cap_net_raw+ep` on linux still gives us a capability
        #[cfg(target_os = "linux")]
        drop_capabilities()?;
        return Ok(());
    }

    // setuid binary, sudo or doas. plain root stays root, like in traceroute
    let Some((uid, gid)) = real_user().or_else(sudo_user).or_else(doas_user) else {
        return Ok(());
    };

    let fail = |what| Error::io(what)(io::Error::last_os_error());
    // SAFETY: plain syscalls. groups and gid first, while we still can
    unsafe {
        if libc::setgroups(1, &raw const gid) != 0 {
            return Err(fail("cannot drop supplementary groups"));
        }
        if libc::setgid(gid) != 0 {
            return Err(fail("cannot drop group privileges"));
        }
        if libc::setuid(uid) != 0 {
            return Err(fail("cannot drop user privileges"));
        }
        if libc::setuid(0) == 0 || libc::geteuid() == 0 {
            return Err(Error::Unsupported("could get root back after dropping it"));
        }
    }
    Ok(())
}

type Ids = (libc::uid_t, libc::gid_t);

// setuid install: euid is root, the real ids are whoever ran it
fn real_user() -> Option<Ids> {
    // SAFETY: plain syscalls
    let ids = unsafe { (libc::getuid(), libc::getgid()) };
    (ids.0 != 0 && ids.1 != 0).then_some(ids)
}

fn sudo_user() -> Option<Ids> {
    let uid = std::env::var("SUDO_UID").ok()?.parse().ok()?;
    let gid = std::env::var("SUDO_GID").ok()?.parse().ok()?;
    (uid != 0 && gid != 0).then_some((uid, gid))
}

// doas only leaves the user name
fn doas_user() -> Option<Ids> {
    let name = CString::new(std::env::var("DOAS_USER").ok()?).ok()?;
    // SAFETY: name is a valid C string. getpwnam returns a static buffer,
    // fields are copied right away and no other threads exist yet
    let ids = unsafe {
        let pw = libc::getpwnam(name.as_ptr());
        if pw.is_null() {
            return None;
        }
        ((*pw).pw_uid, (*pw).pw_gid)
    };
    (ids.0 != 0 && ids.1 != 0).then_some(ids)
}

// clears effective/permitted/inheritable capability sets
#[cfg(target_os = "linux")]
fn drop_capabilities() -> Result<()> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: libc::c_int,
    }
    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const VERSION_3: u32 = 0x2008_0522;

    let mut hdr = Header {
        version: VERSION_3,
        pid: 0,
    };
    let data = [Data::default(); 2];
    // SAFETY: header + two Data structs is the v3 capset(2) ABI
    let rc = unsafe { libc::syscall(libc::SYS_capset, &raw mut hdr, data.as_ptr()) };
    if rc != 0 {
        return Err(Error::io("cannot drop capabilities")(
            io::Error::last_os_error(),
        ));
    }
    Ok(())
}
