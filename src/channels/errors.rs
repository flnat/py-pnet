use std::io;

use pyo3::exceptions::PyOSError;
use pyo3::prelude::*;

// Defined in Python, because PyO3 0.30 crashes when it frees an object of a
// `#[pyclass]` that extends `OSError`.
pyo3::import_exception!(pnet._errors, ChannelClosedError);

pub fn channel_closed() -> PyErr {
    ChannelClosedError::new_err("the channel is closed")
}

/// Keeps the `errno`, so that Python picks the subclass, such as
/// `PermissionError`. PyO3's own conversion drops it.
pub fn os_error(py: Python<'_>, error: &io::Error) -> PyErr {
    let Some(errno) = error.raw_os_error() else {
        return PyOSError::new_err(error.to_string());
    };
    let message = py
        .import("os")
        .and_then(|os| os.call_method1("strerror", (errno,)));
    match message {
        Ok(message) => PyOSError::new_err((errno, message.unbind())),
        Err(failure) => failure,
    }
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
    fn an_error_from_pnet_without_a_number_keeps_its_text() {
        attach(|py| {
            let error = os_error(py, &io::Error::other("Unexpected poll event"));
            assert!(error.is_instance_of::<PyOSError>(py));
            assert_eq!(error.value(py).to_string(), "Unexpected poll event");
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
