use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use zeroize::Zeroize;

static OS_PAGE_SIZE: OnceLock<usize> = OnceLock::new();
static LOCKED_PAGE_REFCOUNTS: OnceLock<Mutex<HashMap<usize, usize>>> = OnceLock::new();

fn os_page_size() -> usize {
    *OS_PAGE_SIZE.get_or_init(|| {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
            let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
            unsafe {
                GetSystemInfo(&mut info);
            }
            let sz = info.dwPageSize as usize;
            if sz > 0 && sz.is_power_of_two() {
                sz
            } else {
                4096
            }
        }
        #[cfg(unix)]
        {
            let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if sz > 0 && (sz as usize).is_power_of_two() {
                sz as usize
            } else {
                4096
            }
        }
        #[cfg(not(any(windows, unix)))]
        {
            4096
        }
    })
}

fn locked_page_refcounts() -> &'static Mutex<HashMap<usize, usize>> {
    LOCKED_PAGE_REFCOUNTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn page_range_for(ptr: usize, len: usize, page_size: usize) -> Option<(usize, usize)> {
    if len == 0 {
        return None;
    }
    debug_assert!(page_size.is_power_of_two());
    let mask = !(page_size - 1);
    let first_page = ptr & mask;
    let last_byte = ptr.checked_add(len - 1)?;
    let last_page = last_byte & mask;
    Some((first_page, last_page))
}

fn os_lock_page(page_addr: usize, page_size: usize) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Memory::VirtualLock;
        unsafe { VirtualLock(page_addr as *const core::ffi::c_void, page_size) != 0 }
    }
    #[cfg(unix)]
    {
        unsafe { libc::mlock(page_addr as *const core::ffi::c_void, page_size) == 0 }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (page_addr, page_size);
        false
    }
}

fn os_unlock_page(page_addr: usize, page_size: usize) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Memory::VirtualUnlock;
        unsafe {
            let _ = VirtualUnlock(page_addr as *const core::ffi::c_void, page_size);
        }
    }
    #[cfg(unix)]
    {
        unsafe {
            let _ = libc::munlock(page_addr as *const core::ffi::c_void, page_size);
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (page_addr, page_size);
    }
}

fn rollback_locked_pages(
    map: &mut HashMap<usize, usize>,
    first_page: usize,
    exclusive_end_page: usize,
    page_size: usize,
) {
    let mut rollback = first_page;
    while rollback < exclusive_end_page {
        if let Some(count) = map.get_mut(&rollback) {
            if *count <= 1 {
                map.remove(&rollback);
                os_unlock_page(rollback, page_size);
            } else {
                *count -= 1;
            }
        }
        rollback += page_size;
    }
}

fn lock_pages_for_range(ptr: usize, len: usize) -> Option<(usize, usize)> {
    let page_size = os_page_size();
    let (first_page, last_page) = page_range_for(ptr, len, page_size)?;
    let mut map = locked_page_refcounts()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let mut page = first_page;
    loop {
        if let Some(count) = map.get_mut(&page) {
            let Some(next) = count.checked_add(1) else {
                rollback_locked_pages(&mut map, first_page, page, page_size);
                return None;
            };
            *count = next;
        } else if os_lock_page(page, page_size) {
            map.insert(page, 1);
        } else {
            rollback_locked_pages(&mut map, first_page, page, page_size);
            return None;
        }
        if page == last_page {
            break;
        }
        page += page_size;
    }

    Some((first_page, last_page))
}

fn unlock_pages_for_range(first_page: usize, last_page: usize) {
    let page_size = os_page_size();
    let mut map = locked_page_refcounts()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let mut page = first_page;
    loop {
        if let Some(count) = map.get_mut(&page) {
            if *count <= 1 {
                map.remove(&page);
                os_unlock_page(page, page_size);
            } else {
                *count -= 1;
            }
        }
        if page == last_page {
            break;
        }
        page += page_size;
    }
}

/// Memory buffer locked against paging (`VirtualLock` on Windows, `mlock` on Unix)
/// with process-global page-granular refcounting and explicit zeroization before
/// unlocking on drop.
pub struct LockedBuffer {
    buf: Vec<u8>,
    locked_range: Option<(usize, usize)>,
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<LockedBuffer>();
};

impl LockedBuffer {
    pub fn new(bytes: Vec<u8>) -> Self {
        let locked_range = if bytes.is_empty() {
            None
        } else {
            lock_pages_for_range(bytes.as_ptr() as usize, bytes.len())
        };
        Self {
            buf: bytes,
            locked_range,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn is_page_locked(&self) -> bool {
        self.locked_range.is_some()
    }
}

impl std::fmt::Debug for LockedBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockedBuffer")
            .field("len", &self.buf.len())
            .field("locked", &self.is_page_locked())
            .field("data", &"<REDACTED>")
            .finish()
    }
}

impl Drop for LockedBuffer {
    fn drop(&mut self) {
        self.buf.zeroize();
        if let Some((first_page, last_page)) = self.locked_range.take() {
            unlock_pages_for_range(first_page, last_page);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page_base(addr: usize) -> usize {
        let ps = os_page_size();
        addr & !(ps - 1)
    }

    fn page_refcount(page_addr: usize) -> usize {
        let map = locked_page_refcounts()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.get(&page_addr).copied().unwrap_or(0)
    }

    #[test]
    fn overlapping_page_buffers_refcount_lock_and_unlock() {
        // Allocate small same-size-class buffers (192 bytes) until we find two residing on the
        // same OS page so we can deterministically exercise shared-page refcounting.
        let mut candidates: Vec<Vec<u8>> = (0..128)
            .map(|i| vec![(i as u8).wrapping_add(1); 192])
            .collect();
        let mut by_page: HashMap<usize, Vec<usize>> = HashMap::new();
        for (idx, buf) in candidates.iter().enumerate() {
            let start = page_base(buf.as_ptr() as usize);
            let end = page_base(buf.as_ptr() as usize + buf.len() - 1);
            if start == end {
                by_page.entry(start).or_default().push(idx);
            }
        }

        let mut pair_opt = None;
        for (&page, idxs) in &by_page {
            if idxs.len() >= 2 && page_refcount(page) == 0 {
                pair_opt = Some((page, idxs[0], idxs[1]));
                break;
            }
        }
        let (shared_page, i0, i1) = pair_opt.unwrap_or_else(|| {
            let (&page, idxs) = by_page
                .iter()
                .find(|(_, idxs)| idxs.len() >= 2)
                .expect("allocator should place at least two 192-byte Vecs on a shared OS page");
            (page, idxs[0], idxs[1])
        });

        let idx_hi = i0.max(i1);
        let idx_lo = i0.min(i1);
        let v_hi = candidates.swap_remove(idx_hi);
        let v_lo = candidates.swap_remove(idx_lo);
        drop(candidates);

        assert_eq!(page_base(v_lo.as_ptr() as usize), shared_page);
        assert_eq!(page_base(v_hi.as_ptr() as usize), shared_page);
        let baseline = page_refcount(shared_page);

        let b1 = LockedBuffer::new(v_lo);
        if !b1.is_page_locked() {
            // Host environment (e.g. RLIMIT_MEMLOCK=0) disallowed page locking.
            assert_eq!(page_refcount(shared_page), baseline);
            return;
        }
        assert_eq!(page_refcount(shared_page), baseline + 1);

        let b2 = LockedBuffer::new(v_hi);
        assert!(b2.is_page_locked());
        assert_eq!(page_refcount(shared_page), baseline + 2);

        drop(b1);
        assert!(
            page_refcount(shared_page) >= 1,
            "dropping first buffer must keep shared page locked while second buffer is alive"
        );
        assert_eq!(page_refcount(shared_page), baseline + 1);

        drop(b2);
        assert_eq!(
            page_refcount(shared_page),
            baseline,
            "shared page refcount must drop back to baseline (0 when isolated) after second drop"
        );
    }

    #[test]
    fn empty_buffer_does_not_lock_pages() {
        let b = LockedBuffer::new(Vec::new());
        assert!(!b.is_page_locked());
        assert!(b.as_bytes().is_empty());
    }

    #[test]
    fn multi_page_buffer_tracks_all_spanned_pages() {
        let ps = os_page_size();
        let bytes = vec![0x5Au8; ps * 2 + 128];
        let ptr = bytes.as_ptr() as usize;
        let len = bytes.len();
        let (first_page, last_page) = page_range_for(ptr, len, ps).expect("non-empty range");
        assert!(last_page > first_page);

        let b = LockedBuffer::new(bytes);
        if !b.is_page_locked() {
            return;
        }

        let mut p = first_page;
        loop {
            assert!(page_refcount(p) >= 1, "page {p:#x} should be refcounted");
            if p == last_page {
                break;
            }
            p += ps;
        }

        drop(b);
        let mid_page = first_page + ps;
        if mid_page < last_page {
            assert_eq!(page_refcount(mid_page), 0);
        }
    }
}
