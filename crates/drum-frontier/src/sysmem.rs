//! Peak resident set size of the current process, straight from the OS
//! (no dependencies): `K32GetProcessMemoryInfo` on Windows, `VmHWM` from
//! `/proc/self/status` on Linux, `getrusage` on macOS.

/// Peak resident set size of this process, in bytes.
#[cfg(windows)]
pub fn peak_rss_bytes() -> Option<u64> {
    win_counters().map(|(_, peak, _)| peak)
}

/// The most memory this process ever had allocated, resident or not, in
/// bytes. Windows takes resident pages away when memory is short, so there
/// the peak resident size can fall well below this.
#[cfg(windows)]
#[cfg_attr(not(feature = "deep"), allow(dead_code))]
pub fn peak_private_bytes() -> Option<u64> {
    win_counters().map(|(_, _, private)| private)
}

#[cfg(not(windows))]
#[cfg_attr(not(feature = "deep"), allow(dead_code))]
pub fn peak_private_bytes() -> Option<u64> {
    None
}

/// (working set, peak working set, peak private bytes).
#[cfg(windows)]
fn win_counters() -> Option<(u64, u64, u64)> {
    use std::ffi::c_void;

    // PROCESS_MEMORY_COUNTERS from psapi.h.
    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }

    let mut c = ProcessMemoryCounters {
        cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
        page_fault_count: 0,
        peak_working_set_size: 0,
        working_set_size: 0,
        quota_peak_paged_pool_usage: 0,
        quota_paged_pool_usage: 0,
        quota_peak_non_paged_pool_usage: 0,
        quota_non_paged_pool_usage: 0,
        pagefile_usage: 0,
        peak_pagefile_usage: 0,
    };
    // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no
    // closing; `c` is a correctly sized, writable PROCESS_MEMORY_COUNTERS.
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) };
    (ok != 0).then_some((
        c.working_set_size as u64,
        c.peak_working_set_size as u64,
        c.peak_pagefile_usage as u64,
    ))
}

/// Peak resident set size of this process, in bytes (`VmHWM`).
#[cfg(target_os = "linux")]
pub fn peak_rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib * 1024)
}

/// Peak resident set size of this process, in bytes (`ru_maxrss`, which
/// macOS reports in bytes).
#[cfg(target_os = "macos")]
pub fn peak_rss_bytes() -> Option<u64> {
    // struct rusage on 64-bit macOS: two 16-byte timevals, then 14 longs.
    #[repr(C)]
    struct RUsage {
        ru_utime: [i64; 2],
        ru_stime: [i64; 2],
        ru_maxrss: i64,
        rest: [i64; 13],
    }
    extern "C" {
        fn getrusage(who: i32, usage: *mut RUsage) -> i32;
    }
    const RUSAGE_SELF: i32 = 0;
    let mut u = RUsage {
        ru_utime: [0; 2],
        ru_stime: [0; 2],
        ru_maxrss: 0,
        rest: [0; 13],
    };
    // SAFETY: `u` matches the platform's struct rusage layout and is writable.
    let rc = unsafe { getrusage(RUSAGE_SELF, &mut u) };
    (rc == 0).then_some(u.ru_maxrss as u64)
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn peak_rss_bytes() -> Option<u64> {
    None
}

/// Current resident set size: the working set on Windows, `VmRSS` on
/// Linux. macOS has no dependency-free call for it, so the peak stands in.
#[cfg(windows)]
#[allow(dead_code)] // only `census` reads it
pub fn current_rss_bytes() -> Option<u64> {
    win_counters().map(|(current, _, _)| current)
}

#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub fn current_rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmRSS:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib * 1024)
}

#[cfg(not(any(windows, target_os = "linux")))]
#[allow(dead_code)]
pub fn current_rss_bytes() -> Option<u64> {
    peak_rss_bytes()
}

#[cfg(test)]
mod tests {
    #[test]
    fn reports_a_plausible_peak() {
        let rss = super::peak_rss_bytes().expect("supported on this OS");
        // More than a page, less than this machine could plausibly have.
        assert!(rss > 4096 && rss < 1 << 40, "{rss}");
    }
}
