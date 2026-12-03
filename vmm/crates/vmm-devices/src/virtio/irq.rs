use std::io;
use vmm_sys_util::eventfd::EventFd;

/// Signal a nonblocking irqfd. A saturated counter already has a pending edge.
pub fn signal_irq(evt: &EventFd) -> io::Result<()> {
    checked_write(|| evt.write(1))
}

fn checked_write(mut write: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    loop {
        match write() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturated_irqfd_is_already_signalled() {
        let evt = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        evt.write(u64::MAX - 1).unwrap();
        signal_irq(&evt).unwrap();
        assert_eq!(evt.read().unwrap(), u64::MAX - 1);
    }

    #[test]
    fn interrupted_irqfd_write_retries() {
        let evt = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        let mut interrupted = true;
        checked_write(|| {
            if std::mem::take(&mut interrupted) {
                Err(io::Error::from_raw_os_error(libc::EINTR))
            } else {
                evt.write(1)
            }
        })
        .unwrap();
        assert_eq!(evt.read().unwrap(), 1);
    }

    #[test]
    fn closed_irqfd_reports_ebadf() {
        use std::os::fd::AsRawFd;

        let event = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        let fd = event.as_raw_fd();
        // Use a private fd table so another test cannot reuse fd between
        // close and write. The child only performs async-signal-safe operations.
        unsafe {
            let pid = libc::fork();
            if pid == 0 {
                drop(event);
                let result = checked_write(|| {
                    if libc::eventfd_write(fd, 1) == -1 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(())
                    }
                });
                libc::_exit(
                    if result.err().and_then(|e| e.raw_os_error()) == Some(libc::EBADF) {
                        0
                    } else {
                        1
                    },
                );
            }

            assert!(pid > 0);
            let mut status = 0;
            assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
            assert_eq!(status, 0);
        }
    }
}
