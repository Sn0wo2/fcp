cfg_if::cfg_if! {
    if #[cfg(any(target_os = "linux", target_os = "android"))] {
        mod linux;
        pub(crate) use linux::Wire;
    } else if #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))] {
        mod bsd;
        pub(crate) use bsd::Wire;
    } else if #[cfg(all(
        target_os = "windows",
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
    ))] {
        mod windows;
        pub(crate) use windows::Wire;
    } else {
        mod unsupported;
        pub(crate) use unsupported::Wire;
    }
}
