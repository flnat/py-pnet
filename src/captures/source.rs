//! Reads from Python's files, so that everything that Python can open works.

use std::path::PathBuf;

use pyo3::exceptions::{
    PyBlockingIOError, PyMemoryError, PyRuntimeError, PyStopIteration, PyTypeError,
    PyUnicodeDecodeError, PyValueError,
};
use pyo3::inspect::PyStaticExpr;
use pyo3::prelude::*;
use pyo3::types::{IntoPyDict, PyBytes, PyString};
use pyo3::{
    PyTraverseError, PyTypeInfo, PyVisit, intern, type_hint_identifier, type_hint_subscript,
    type_hint_union,
};

use crate::support::errors::wrong_type;

/// The most bytes that one call reads.
const CHUNK: usize = 65_536;

/// What a capture is read from.
pub enum FileInput {
    Path(Py<PyAny>),
    Open(Py<PyAny>),
}

impl<'py> FromPyObject<'_, 'py> for FileInput {
    type Error = PyErr;

    const INPUT_TYPE: PyStaticExpr = type_hint_union!(
        &<PathBuf as FromPyObject<'_, '_>>::INPUT_TYPE,
        &type_hint_subscript!(
            type_hint_identifier!("_typeshed", "SupportsRead"),
            PyBytes::TYPE_HINT
        )
    );

    fn extract(object: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        if object.is_instance_of::<PyString>() || object.hasattr("__fspath__")? {
            return Ok(Self::Path(object.to_owned().unbind()));
        }
        if object.hasattr("read")? {
            return Ok(Self::Open(object.to_owned().unbind()));
        }
        let expected = "a path or an open binary file";
        if object.is_instance_of::<PyBytes>() {
            return Err(PyTypeError::new_err(format!(
                "expected {expected}, got bytes. Put the contents of a file into io.BytesIO"
            )));
        }
        Err(wrong_type(expected, object))
    }
}

/// Why there is no next packet.
pub enum Failure {
    /// The file raised an error. Reading can go on after it.
    File(PyErr),
    /// The contents are cut off or damaged, or the file gave a wrong answer. So nothing after it can be read.
    Contents(PyErr),
}

impl From<PyErr> for Failure {
    fn from(error: PyErr) -> Self {
        Self::File(error)
    }
}

impl From<Failure> for PyErr {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::File(error) | Failure::Contents(error) => error,
        }
    }
}

/// A file with the bytes that have arrived from it.
pub struct Source {
    file: Py<PyAny>,
    /// The method that reads.
    read: Py<PyAny>,
    /// Whether that is `read1`, which does not wait until it has all bytes.
    read1: bool,
    /// Whether py-pnet opened the file.
    ours: bool,
    buffer: Vec<u8>,
    /// Where in the buffer the bytes begin that are not used yet.
    start: usize,
}

impl Source {
    pub fn open(py: Python<'_>, input: FileInput) -> PyResult<Self> {
        let (file, ours) = match input {
            FileInput::Path(path) => {
                // The reader has a buffer of its own.
                let options = [("buffering", 0)].into_py_dict(py)?;
                let file = py
                    .import("io")?
                    .call_method("open", (path, "rb"), Some(&options))?;
                (file, true)
            }
            FileInput::Open(file) => (file.into_bound(py), false),
        };
        let read1 = file.getattr_opt("read1")?;
        Ok(Self {
            read1: read1.is_some(),
            read: read1.map_or_else(|| file.getattr("read"), Ok)?.unbind(),
            file: file.unbind(),
            ours,
            buffer: Vec::new(),
            start: 0,
        })
    }

    /// The bytes that have arrived and are not used yet.
    pub fn bytes(&self) -> &[u8] {
        &self.buffer[self.start..]
    }

    /// Marks the next bytes as used.
    pub fn skip(&mut self, size: usize) {
        self.start += size;
    }

    /// Waits until `size` bytes are there. False if the file ends before.
    pub fn fill(&mut self, py: Python<'_>, size: usize) -> Result<bool, Failure> {
        if self.bytes().len() >= size {
            return Ok(true);
        }
        self.buffer.drain(..self.start);
        self.start = 0;
        while self.buffer.len() < size {
            // The size comes from the file and can be wrong. So the buffer grows
            // only with the bytes that arrive, and never far above the size.
            let len = self.buffer.len();
            if self.buffer.capacity() - len < CHUNK {
                self.buffer
                    .try_reserve_exact(CHUNK.max(len.min(size - len)))
                    .map_err(|error| PyMemoryError::new_err(error.to_string()))?;
            }
            let chunk = self.read(py)?;
            if chunk.as_bytes().is_empty() {
                return Ok(false);
            }
            self.buffer.extend_from_slice(chunk.as_bytes());
        }
        Ok(true)
    }

    /// Reads what is there, at most `CHUNK` bytes. Empty at the end of the file.
    fn read<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyBytes>, Failure> {
        let answer = self.read.bind(py).call1((CHUNK,));
        let mut chunk = answer.map_err(|error| clearer(py, error))?;
        // `read1` of a non-blocking file has the same answer for "nothing yet" and
        // for the end. `read` has two.
        if self.read1
            && chunk
                .cast::<PyBytes>()
                .is_ok_and(|chunk| chunk.as_bytes().is_empty())
        {
            let read = intern!(py, "read");
            let answer = self.file.bind(py).call_method1(read, (1,));
            chunk = answer.map_err(|error| clearer(py, error))?;
        }
        if chunk.is_none() {
            let message = "the file has no data yet";
            return Err(PyBlockingIOError::new_err((libc::EAGAIN, message)).into());
        }
        // After a wrong answer, some bytes of the file are missing.
        if chunk.is_instance_of::<PyString>() {
            return Err(Failure::Contents(text_mode()));
        }
        let chunk = chunk.cast_into::<PyBytes>().map_err(|error| {
            let answer = error.into_inner();
            Failure::Contents(wrong_type("bytes from the file", answer.as_borrowed()))
        })?;
        match chunk.as_bytes().len() {
            0..=CHUNK => Ok(chunk),
            size => Err(Failure::Contents(PyValueError::new_err(format!(
                "the file returned {size} bytes, but at most {CHUNK} were asked for"
            )))),
        }
    }

    /// Closes the file if py-pnet opened it.
    pub fn close(self, py: Python<'_>) -> PyResult<()> {
        if self.ours {
            self.file.bind(py).call_method0("close")?;
        }
        Ok(())
    }

    /// Shows Python's garbage collector the objects that this one keeps.
    pub fn traverse(&self, visit: &PyVisit<'_>) -> Result<(), PyTraverseError> {
        visit.call(&self.file)?;
        visit.call(&self.read)
    }
}

/// The same error, or a new one if the file's own would mislead.
fn clearer(py: Python<'_>, error: PyErr) -> PyErr {
    let clearer = if error.is_instance_of::<PyUnicodeDecodeError>(py) {
        text_mode()
    } else if error.is_instance_of::<PyStopIteration>(py) {
        // A loop over the reader would take it for the end of the file.
        PyRuntimeError::new_err("the file raised StopIteration")
    } else {
        return error;
    };
    clearer.set_cause(py, Some(error));
    clearer
}

fn text_mode() -> PyErr {
    PyTypeError::new_err("the file is open as text. Open it with the mode \"rb\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channels::testing::attach;

    #[test]
    fn the_buffer_grows_only_with_the_bytes_that_arrive() {
        attach(|py| {
            for arrive in [10, 5 * CHUNK] {
                let data = PyBytes::new(py, &vec![7; arrive]);
                let file = py.import("io").unwrap().call_method1("BytesIO", (data,));
                let input = FileInput::Open(file.unwrap().unbind());
                let mut source = Source::open(py, input).unwrap();
                assert!(matches!(source.fill(py, 128 << 20), Ok(false)));
                assert_eq!(source.bytes().len(), arrive);
                assert!(source.buffer.capacity() <= 2 * arrive + CHUNK);
            }
        });
    }
}
