//! Container definitions.

/// Define SSZ containers: each struct gets its [`Ssz`](crate::Ssz) implementation, with the
/// fields in declaration order.
///
/// ```
/// verity_ssz::container! {
///     #[derive(Clone, Debug, Default, PartialEq, Eq)]
///     pub struct Checkpoint {
///         pub epoch: u64,
///         pub root: verity_ssz::ByteVector<32>,
///     }
/// }
/// ```
///
/// A progressive container (EIP-7495) states its `ACTIVE_FIELDS` the way the specification
/// does:
///
/// ```
/// verity_ssz::container! {
///     #[active_fields(width = 3, gaps = [1])]
///     pub struct Sparse {
///         pub a: u64,
///         pub b: u8,
///     }
/// }
/// ```
#[macro_export]
macro_rules! container {
    () => {};
    (
        #[active_fields(width = $width:expr, gaps = [$($gap:expr),* $(,)?])]
        $(#[$meta:meta])*
        $vis:vis struct $name:ident {
            $( $(#[$fmeta:meta])* $fvis:vis $field:ident : $ty:ty ),* $(,)?
        }
        $($rest:tt)*
    ) => {
        $(#[$meta])*
        $vis struct $name {
            $( $(#[$fmeta])* $fvis $field : $ty ),*
        }
        $crate::__container_impl!(
            $name,
            |fields| $crate::TypeDef::ProgressiveContainer(
                fields,
                $crate::active_fields($width, &[$($gap),*]),
            ),
            $($field : $ty),*
        );
        $crate::container!($($rest)*);
    };
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident {
            $( $(#[$fmeta:meta])* $fvis:vis $field:ident : $ty:ty ),* $(,)?
        }
        $($rest:tt)*
    ) => {
        $(#[$meta])*
        $vis struct $name {
            $( $(#[$fmeta])* $fvis $field : $ty ),*
        }
        $crate::__container_impl!($name, $crate::TypeDef::Container, $($field : $ty),*);
        $crate::container!($($rest)*);
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __container_impl {
    ($name:ident, $def:expr, $($field:ident : $ty:ty),*) => {
        impl $name {
            const __FIELDS: usize = [$(stringify!($field)),*].len();
            /// Field offsets in the value, where the fields end, the largest alignment.
            const __LAYOUT: ([usize; Self::__FIELDS], usize, usize) =
                $crate::value::container_layout(
                    [$((<$ty as $crate::Ssz>::MEM_SIZE, <$ty as $crate::Ssz>::MEM_ALIGN)),*],
                    <Self as $crate::Ssz>::FIXED,
                );
        }

        impl $crate::Ssz for $name {
            const FIXED: bool = true $(&& <$ty as $crate::Ssz>::FIXED)*;
            const MEM_SIZE: usize = if Self::FIXED {
                Self::__LAYOUT.1.div_ceil(Self::__LAYOUT.2) * Self::__LAYOUT.2
            } else {
                $crate::value::PART_REF_SIZE
            };
            const MEM_ALIGN: usize = if Self::FIXED { Self::__LAYOUT.2 } else { 8 };

            fn def() -> $crate::TypeDef {
                let fields = vec![$(<$ty as $crate::Ssz>::def()),*];
                ($def)(fields)
            }

            fn store(&self, w: &mut $crate::value::Writer, base: usize, at: usize) {
                if Self::FIXED {
                    let mut offsets = Self::__LAYOUT.0.iter();
                    $(
                        self.$field.store(w, base, at + offsets.next().expect("one per field"));
                    )*
                } else {
                    // A variable size container in place is a `PartRef` to one nested value.
                    let part = w.reserve(0);
                    self.store_value(w);
                    w.put_part_ref(base, at, part, 1);
                }
            }

            fn load(buf: &[u8], base: usize, at: usize) -> Result<Self, $crate::Error> {
                if Self::FIXED {
                    let mut offsets = Self::__LAYOUT.0.iter();
                    Ok(Self {
                        $(
                            $field: <$ty as $crate::Ssz>::load(
                                buf,
                                base,
                                at + offsets.next().expect("one per field"),
                            )?,
                        )*
                    })
                } else {
                    let (part, _) = $crate::value::get_part_ref(buf, base, at);
                    Self::load_value(buf, part)
                }
            }

            fn store_value(&self, w: &mut $crate::value::Writer) {
                let base = w.begin(Self::__LAYOUT.1);
                let mut offsets = Self::__LAYOUT.0.iter();
                $(
                    self.$field.store(w, base, base + offsets.next().expect("one per field"));
                )*
                w.end(base);
            }

            fn load_value(buf: &[u8], at: usize) -> Result<Self, $crate::Error> {
                let mut offsets = Self::__LAYOUT.0.iter();
                Ok(Self {
                    $(
                        $field: <$ty as $crate::Ssz>::load(
                            buf,
                            at,
                            at + offsets.next().expect("one per field"),
                        )?,
                    )*
                })
            }
        }
    };
}
