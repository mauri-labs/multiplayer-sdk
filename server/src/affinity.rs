//! Current-thread CPU affinity. Linux uses `sched_getaffinity` /
//! `sched_setaffinity` and honors a noncontiguous process cpuset.

/// CPUs the calling thread may run on (bit indices, possibly noncontiguous).
pub fn allowed() -> anyhow::Result<Vec<usize>> {
    #[cfg(target_os = "linux")]
    {
        linux::allowed()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(Vec::new())
    }
}

/// Pin the calling OS thread to a single allowed CPU.
pub fn pin(cpu: usize) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux::pin(cpu)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cpu;
        anyhow::bail!("cpu affinity pinning is not supported on this platform");
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use libc::{
        CPU_ISSET, CPU_SET, CPU_SETSIZE, CPU_ZERO, cpu_set_t, sched_getaffinity, sched_setaffinity,
    };
    use std::mem;

    fn mask() -> anyhow::Result<cpu_set_t> {
        unsafe {
            let mut set: cpu_set_t = mem::zeroed();
            CPU_ZERO(&mut set);
            if sched_getaffinity(0, mem::size_of::<cpu_set_t>(), &mut set) != 0 {
                return Err(std::io::Error::last_os_error()).map_err(Into::into);
            }
            Ok(set)
        }
    }

    fn from_mask(set: &cpu_set_t) -> Vec<usize> {
        (0..CPU_SETSIZE as usize)
            .filter(|&cpu| unsafe { CPU_ISSET(cpu, set) })
            .collect()
    }

    pub(super) fn allowed() -> anyhow::Result<Vec<usize>> {
        Ok(from_mask(&mask()?))
    }

    pub(super) fn pin(cpu: usize) -> anyhow::Result<()> {
        anyhow::ensure!(
            cpu < CPU_SETSIZE as usize,
            "cpu {cpu} exceeds CPU_SETSIZE ({CPU_SETSIZE})"
        );
        let current = mask()?;
        anyhow::ensure!(
            unsafe { CPU_ISSET(cpu, &current) },
            "cpu {cpu} is outside the allowed cpuset {:?}",
            from_mask(&current)
        );
        unsafe {
            let mut set: cpu_set_t = mem::zeroed();
            CPU_ZERO(&mut set);
            CPU_SET(cpu, &mut set);
            if sched_setaffinity(0, mem::size_of::<cpu_set_t>(), &set) != 0 {
                return Err(std::io::Error::last_os_error()).map_err(Into::into);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_shape() {
        let cpus = allowed().unwrap();
        #[cfg(target_os = "linux")]
        {
            assert!(!cpus.is_empty());
            let mut sorted = cpus.clone();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(cpus, sorted, "allowed cpus must be unique ascending");
        }
        #[cfg(not(target_os = "linux"))]
        assert!(cpus.is_empty());
    }

    #[test]
    fn pin_rejects_impossible_index() {
        let err = pin(usize::MAX).unwrap_err().to_string();
        assert!(!err.is_empty());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn pin_errors_off_linux() {
        assert!(pin(0).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pin_only_disposable_thread() {
        let cpus = allowed().unwrap();
        let cpu = cpus[0];
        let joined = std::thread::spawn(move || {
            pin(cpu)?;
            let after = allowed()?;
            anyhow::ensure!(after == vec![cpu], "expected [{cpu}], got {after:?}");
            Ok::<_, anyhow::Error>(())
        })
        .join()
        .expect("disposable thread panicked");
        joined.unwrap();
        // Parent thread affinity must be unchanged by the child pin.
        assert!(allowed().unwrap().contains(&cpu));
    }
}
