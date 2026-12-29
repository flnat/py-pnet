use std::io;

use pyo3::exceptions::{PyNotImplementedError, PyOSError, PyValueError};
use pyo3::prelude::*;

// Defined in Python, because PyO3 0.30 crashes when it frees an object of a
// `#[pyclass]` that extends `OSError`.
pyo3::import_exception!(pnet._errors, ChannelClosedError);

/// Shows how to get the right to open channels.
const HELP: &str = "https://flnat.github.io/py-pnet/channels/#root-and-permissions";

pub fn channel_closed() -> PyErr {
    ChannelClosedError::new_err("the channel is closed")
}

/// Keeps the `errno`, so that Python picks the subclass, such as
/// `PermissionError`. PyO3's own conversion drops it. An error of py-pnet itself
/// has none, and tells what this system cannot do or which argument is wrong.
pub fn os_error(py: Python<'_>, error: &io::Error) -> PyErr {
    let Some(errno) = error.raw_os_error() else {
        return match error.kind() {
            io::ErrorKind::Unsupported => PyNotImplementedError::new_err(error.to_string()),
            io::ErrorKind::InvalidInput => PyValueError::new_err(error.to_string()),
            _ => PyOSError::new_err(error.to_string()),
        };
    };
    match strerror(py, errno) {
        Ok(message) => PyOSError::new_err((errno, message)),
        Err(failure) => failure,
    }
}

/// Like `os_error`, for a channel that does not open. If the program has no right
/// to open one, the error says how to get it.
pub fn open_error(py: Python<'_>, error: &io::Error) -> PyErr {
    let (errno, right) = match error.raw_os_error() {
        // `EACCES` comes from a security module such as SELinux here, and then more
        // rights don't help.
        Some(errno @ libc::EPERM) if cfg!(target_os = "linux") => {
            (errno, "the capability CAP_NET_RAW, which root usually has")
        }
        Some(errno @ (libc::EPERM | libc::EACCES)) if cfg!(not(target_os = "linux")) => {
            (errno, "root")
        }
        _ => return os_error(py, error),
    };
    match strerror(py, errno) {
        Ok(message) => PyOSError::new_err((
            errno,
            format!("{message}: a channel needs {right}. See {HELP}"),
        )),
        Err(failure) => failure,
    }
}

fn strerror(py: Python<'_>, errno: i32) -> PyResult<String> {
    py.import("os")?
        .call_method1("strerror", (errno,))?
        .extract()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channels::testing::attach;
    use pyo3::exceptions::PyPermissionError;

    #[test]
    fn a_system_error_keeps_its_number_and_its_subclass() {
        attach(|py| {
            // EPERM is 1 on Linux and on macOS.
            let error = os_error(py, &io::Error::from_raw_os_error(1));
            assert!(error.is_instance_of::<PyPermissionError>(py));
            let value = error.value(py);
            assert_eq!(value.getattr("errno").unwrap().extract::<i32>().unwrap(), 1);
            assert_eq!(value.to_string(), "[Errno 1] Operation not permitted");
        });
    }

    #[test]
    fn only_a_missing_right_gets_advice() {
        attach(|py| {
            let linux = cfg!(target_os = "linux");
            for (errno, has_advice) in [(libc::EPERM, true), (libc::EACCES, !linux)] {
                let error = open_error(py, &io::Error::from_raw_os_error(errno));
                assert!(error.is_instance_of::<PyPermissionError>(py));
                let value = error.value(py);
                let kept: i32 = value.getattr("errno").unwrap().extract().unwrap();
                assert_eq!(kept, errno);
                assert_eq!(value.to_string().contains(HELP), has_advice);
            }
            let error = open_error(py, &io::Error::from_raw_os_error(libc::EMFILE));
            assert!(!error.value(py).to_string().contains(HELP));
        });
    }

    #[test]
    fn an_error_from_pnet_without_a_number_keeps_its_text() {
        attach(|py| {
            let error = os_error(py, &io::Error::other("Unexpected poll event"));
            assert!(error.is_instance_of::<PyOSError>(py));
            assert_eq!(error.value(py).to_string(), "Unexpected poll event");
        });
    }

    #[test]
    fn only_errors_of_the_system_are_os_errors() {
        attach(|py| {
            let ours = io::Error::new(io::ErrorKind::Unsupported, "only on Linux");
            assert!(os_error(py, &ours).is_instance_of::<PyNotImplementedError>(py));
            let ours = io::Error::new(io::ErrorKind::InvalidInput, "wrong type");
            assert!(os_error(py, &ours).is_instance_of::<PyValueError>(py));
            for errno in [libc::ENOTSUP, libc::EINVAL] {
                let system = io::Error::from_raw_os_error(errno);
                assert!(os_error(py, &system).is_instance_of::<PyOSError>(py));
            }
        });
    }

    #[test]
    fn a_closed_channel_is_an_os_error_with_a_message() {
        attach(|py| {
            let error = channel_closed();
            assert!(error.is_instance_of::<PyOSError>(py));
            assert_eq!(error.value(py).to_string(), "the channel is closed");
        });
    }
}
