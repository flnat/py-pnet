use pyo3::IntoPyObjectExt;
use pyo3::buffer::PyBuffer;
use pyo3::exceptions::{PyBufferError, PyTypeError};
use pyo3::inspect::PyStaticExpr;
use pyo3::prelude::*;
use pyo3::types::{PyTuple, PyType};

use crate::support::errors::packet_error;
use crate::support::guard::contain;

/// Decodes one field, turning a panic in pnet into `PacketError`.
pub fn read_field<T>(packet: &str, field: &str, read: impl FnOnce() -> T) -> PyResult<T> {
    contain(read).map_err(|_| packet_error(format!("{packet}.{field} is malformed")))
}

/// A copy of the bytes in any Python object that exposes them.
pub struct ByteInput(pub Box<[u8]>);

impl<'py> FromPyObject<'_, 'py> for ByteInput {
    type Error = PyErr;

    const INPUT_TYPE: PyStaticExpr = <PyBuffer<u8> as FromPyObject<'_, '_>>::INPUT_TYPE;

    fn extract(object: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        let py = object.py();
        let buffer = PyBuffer::<u8>::get(&object).map_err(|error| {
            // An array of wider items is the wrong type, not a broken buffer.
            if error.is_instance_of::<PyBufferError>(py) {
                PyTypeError::new_err("the items of the buffer must be bytes")
            } else {
                error
            }
        })?;
        Ok(Self(buffer.to_vec(py)?.into_boxed_slice()))
    }
}

/// Repeated items, such as TCP options, as a Python tuple.
pub struct Items<T>(pub Vec<T>);

impl<'py, T> IntoPyObject<'py> for Items<T>
where
    T: IntoPyObject<'py>,
{
    type Target = PyTuple;
    type Output = Bound<'py, PyTuple>;
    type Error = PyErr;

    const OUTPUT_TYPE: PyStaticExpr = pyo3::type_hint_subscript!(
        pyo3::type_hint_identifier!("builtins", "tuple"),
        T::OUTPUT_TYPE,
        PyStaticExpr::Constant {
            value: pyo3::inspect::PyStaticConstant::Ellipsis
        }
    );

    fn into_pyobject(self, py: Python<'py>) -> PyResult<Self::Output> {
        PyTuple::new(py, self.0)
    }
}

/// A function and its arguments, which make an equal object.
pub fn reduce<'py>(
    py: Python<'py>,
    function: &str,
    arguments: impl IntoPyObject<'py, Target = PyTuple, Error = PyErr>,
) -> PyResult<Bound<'py, PyAny>> {
    let function = py.import("pnet._core")?.getattr(function)?;
    (function, arguments).into_bound_py_any(py)
}

/// Load a pickled packet. For `pickle` only.
#[pyfunction]
#[pyo3(signature = (cls, data, recipe, /))]
pub fn _load_packet<'py>(
    cls: &Bound<'py, PyType>,
    data: &Bound<'py, PyAny>,
    recipe: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    cls.call_method1("_load", (data, recipe))
}

/// Declares a packet class on top of a pnet packet view.
///
/// Each field names its Python type and how to read it from the view, then the
/// type of its argument and how to write it to a draft. An `(omitted)` field
/// may be left out when building. The class owns a copy of its bytes and
/// decodes a field when it is read. `Build` holds what fields cannot express.
macro_rules! packet {
    (
        $(#[$class_meta:meta])*
        $name:ident($view:ident, $header:ident $(, $with_checksum:ident)?) {
            $(
                $(#[$field_meta:meta])*
                $field:ident $(($omitted:ident))?: $type:ty = $read:expr,
                    $input:ty => $write:expr;
            )+
        }
    ) => {
        $(#[$class_meta])*
        #[allow(clippy::upper_case_acronyms)]
        #[pyo3::pyclass(frozen, eq, hash, module = "pnet.packet")]
        pub struct $name {
            data: Box<[u8]>,
            /// None for a parsed packet.
            recipe: Option<$crate::packets::build::Recipe>,
        }

        /// Only the bytes count, not how the packet came to be.
        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.data == other.data
            }
        }

        impl std::hash::Hash for $name {
            fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                self.data.hash(state);
            }
        }

        impl $crate::packets::build::Header for $header<'static> {
            fn minimum_size() -> usize {
                $header::minimum_packet_size()
            }

            fn owned(bytes: Vec<u8>) -> Self {
                $header::owned(bytes).expect("the size was checked")
            }

            fn bytes(&self) -> &[u8] {
                pnet::packet::Packet::packet(self)
            }
        }

        impl $name {
            pub(crate) fn from_bytes(data: Box<[u8]>) -> pyo3::PyResult<Self> {
                use $crate::packets::build::Build;
                let minimum = Self::measure_header(&data).map_err(|problem| {
                    $crate::support::errors::packet_error(format!(
                        "{} {problem}",
                        stringify!($name),
                    ))
                })?;
                if data.len() < minimum {
                    return Err($crate::support::errors::packet_error(format!(
                        "{} needs at least {} bytes, got {}",
                        stringify!($name),
                        minimum,
                        data.len(),
                    )));
                }
                let end = $crate::support::guard::contain(|| Self::end(&data)).map_err(|_| {
                    $crate::support::errors::packet_error(format!(
                        "{} cannot be parsed",
                        stringify!($name),
                    ))
                })?;
                let data = if end < data.len() { data[..end].into() } else { data };
                Ok(Self { data, recipe: None })
            }

            fn read<T>(&self, field: &str, read: impl FnOnce(&$view<'_>) -> T) -> pyo3::PyResult<T> {
                $crate::packets::declare::read_field(stringify!($name), field, || {
                    read(&$view::new(&self.data).expect("the size was checked"))
                })
            }

            /// Changes a copy of `original`, or a new packet if there is none.
            fn draft(
                original: Option<&Self>,
                change: impl FnOnce(
                    &mut $crate::packets::build::Draft<$header<'static>>,
                ) -> pyo3::PyResult<()>,
            ) -> pyo3::PyResult<Self> {
                use $crate::packets::build::{Build, Draft, Recipe};
                $crate::support::guard::contain(|| {
                    let mut draft = match original {
                        Some(Self { data, recipe: Some(recipe) }) => {
                            Draft::split(stringify!($name), data, recipe)
                        }
                        Some(Self { data, recipe: None }) => {
                            let recipe = Recipe::parsed(
                                Self::measure_header(data).expect("the size was checked"),
                                Self::extension_size(data),
                                Self::parts(data),
                            );
                            Draft::split(stringify!($name), data, &recipe)
                        }
                        None => {
                            let mut draft = Draft::new(stringify!($name), Self::header_size());
                            Self::defaults(&mut draft);
                            draft
                        }
                    };
                    change(&mut draft)?;
                    if original.is_some() {
                        draft.fill::<Self>();
                    }
                    let data = Self::finish(&mut draft)?.into_boxed_slice();
                    draft.check_header(Self::PAYLOAD, || Self::extension_size(&data))?;
                    if let Some(original) = original {
                        let covers_addresses = false $(|| !stringify!($with_checksum).is_empty())?;
                        let checksum = [$(stringify!($field)),+]
                            .contains(&"checksum")
                            .then_some(covers_addresses);
                        draft.check_lengths::<Self>(&original.data, &data, checksum)?;
                    }
                    Ok(Self { data, recipe: Some(draft.recipe()) })
                })
                .unwrap_or_else(|_| {
                    Err($crate::support::errors::packet_error(format!(
                        "{} cannot be built",
                        stringify!($name)
                    )))
                })
            }
        }

        #[pyo3::pymethods]
        #[allow(clippy::too_many_arguments)]
        impl $name {
            /// Build a packet. Omitted lengths are computed, and checksums where
            /// the packet alone is enough.
            #[new]
            #[pyo3(signature = (*, $($field $(= $crate::packets::build::$omitted())?),+))]
            fn new($($field: $crate::packets::build::Argument<$input>),+) -> pyo3::PyResult<Self> {
                Self::draft(None, |draft| {
                    $(draft.apply(stringify!($field), $field, $write)?;)+
                    Ok(())
                })
            }

            /// Return a copy with the named fields changed.
            ///
            /// Lengths and checksums that you never passed are computed again.
            /// Pass None to compute one that you passed or parsed. New content that
            /// doesn't fit a length that you don't name raises `PacketError`.
            $(#[doc = concat!(
                "For a checksum that covers the IP addresses, call `",
                stringify!($with_checksum),
                "` instead."
            )])?
            #[pyo3(signature = (*, $($field = $crate::packets::build::omitted()),+))]
            fn replace(
                &self,
                $($field: $crate::packets::build::Argument<$input>),+
            ) -> pyo3::PyResult<Self> {
                Self::draft(Some(self), |draft| {
                    $(draft.apply(stringify!($field), $field, $write)?;)+
                    Ok(())
                })
            }

            $(
                /// Return a copy with the checksum for these IP addresses.
                ///
                /// `replace` on the copy computes it again for the same addresses.
                fn $with_checksum(
                    &self,
                    source: $crate::packets::build::AddressInput<std::net::IpAddr>,
                    destination: $crate::packets::build::AddressInput<std::net::IpAddr>,
                ) -> pyo3::PyResult<Self> {
                    Self::draft(Some(self), |draft| draft.use_addresses(source, destination))
                }
            )?

            /// Parse a packet from bytes. The packet keeps its own copy.
            ///
            /// Some types leave out bytes after their own end. The guide lists them.
            #[staticmethod]
            #[pyo3(signature = (data, /))]
            fn parse(data: $crate::packets::declare::ByteInput) -> pyo3::PyResult<Self> {
                Self::from_bytes(data.0)
            }

            $(
                $(#[$field_meta])*
                #[getter]
                fn $field(&self) -> pyo3::PyResult<$type> {
                    self.read(stringify!($field), $read)
                }
            )+

            /// Packets never change, so a copy is the same object.
            fn __copy__(slf: pyo3::Py<Self>) -> pyo3::Py<Self> {
                slf
            }

            fn __deepcopy__(
                slf: pyo3::Py<Self>,
                _memo: &pyo3::Bound<'_, pyo3::PyAny>,
            ) -> pyo3::Py<Self> {
                slf
            }

            fn __reduce__<'py>(
                slf: &pyo3::Bound<'py, Self>,
            ) -> pyo3::PyResult<pyo3::Bound<'py, pyo3::PyAny>> {
                use $crate::packets::build::Recipe;
                use pyo3::types::PyAnyMethods;
                let Self { data, recipe } = slf.get();
                let recipe = recipe.as_ref().map(Recipe::save);
                let state = (slf.get_type(), pyo3::types::PyBytes::new(slf.py(), data), recipe);
                $crate::packets::declare::reduce(slf.py(), "_load_packet", state)
            }

            /// For `pickle`. Refuses what neither `parse` nor building can make.
            #[staticmethod]
            #[pyo3(signature = (data, recipe, /))]
            fn _load(
                data: $crate::packets::declare::ByteInput,
                recipe: &pyo3::Bound<'_, pyo3::PyAny>,
            ) -> pyo3::PyResult<Self> {
                use $crate::packets::build::{Input, SavedRecipe, load};
                use $crate::support::errors::{NOT_LOADED, packet_error, read_state};
                let refused = || packet_error(format!("{} {NOT_LOADED}", stringify!($name)));
                let recipe: Option<SavedRecipe> =
                    read_state(recipe.as_borrowed())?.ok_or_else(refused)?;
                let Some(recipe) = recipe else {
                    return Self::from_bytes(data.0);
                };
                let fields = [$((stringify!($field), <$input as Input>::COMPUTABLE)),+];
                let computable = fields.into_iter().filter(|field| field.1).map(|field| field.0);
                let covers_addresses = false $(|| !stringify!($with_checksum).is_empty())?;
                let recipe = $crate::support::guard::contain(|| {
                    load::<Self>(stringify!($name), &data.0, recipe, computable, covers_addresses)
                });
                match recipe {
                    Ok(Some(recipe)) => Ok(Self { data: data.0, recipe: Some(recipe) }),
                    _ => Err(refused()),
                }
            }

            fn __bytes__(&self) -> std::borrow::Cow<'_, [u8]> {
                std::borrow::Cow::Borrowed(&self.data)
            }

            fn __len__(&self) -> usize {
                self.data.len()
            }

            fn __repr__(slf: &pyo3::Bound<'_, Self>) -> pyo3::PyResult<String> {
                use pyo3::types::{PyAnyMethods, PyStringMethods};
                let mut fields = Vec::new();
                $(
                    let name = stringify!($field);
                    fields.push(match slf.getattr(name) {
                        Ok(value) => format!("{name}={}", value.repr()?.to_cow()?),
                        Err(_) => format!("{name}=<malformed>"),
                    });
                )+
                Ok(format!("{}({})", stringify!($name), fields.join(", ")))
            }
        }
    };
}
