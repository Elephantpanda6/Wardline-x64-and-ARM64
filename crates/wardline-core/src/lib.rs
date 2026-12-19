#![forbid(unsafe_code)]

pub mod binary;
pub mod capability;
pub mod lolbin;
pub mod path;
pub mod pe;
pub mod platform;
pub mod provenance;

pub use binary::{
    inspect_binary_bytes, inspect_binary_file, validate_binary_policy, BinaryArch, BinaryFormat,
    BinaryInfo,
};
pub use capability::{ActionRequest, CapabilityScope, Decision, EffectKind, NetMethod};
pub use lolbin::{classify_executable_for_os, classify_executable_name, ExecutableRisk};
pub use path::{
    is_host_prefix_match, is_lexical_prefix_match, normalize_host_lexical_path,
    normalize_posix_lexical_path, normalize_windows_lexical_path, validate_safe_host_path,
    validate_safe_posix_path, validate_safe_windows_path,
};
pub use pe::{
    inspect_pe_bytes, inspect_pe_file, validate_architecture_policy, ArchValidation, PeClass,
    PeInfo,
};
pub use platform::{
    detect_host_platform_profile, DeviceClass, HostPlatformProfile, SiliconFamily, TargetOs,
};
pub use provenance::{
    extract_opaque_handles, is_valid_opaque_handle, ConfidentialityLevel, IntegrityLevel,
    ProvenanceLabel, MAX_PROVENANCE_SOURCES, OPAQUE_HANDLE_PREFIX,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetArch {
    X64,
    Arm64,
}

impl TargetArch {
    pub const fn host() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            Self::Arm64
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Self::X64
        }
    }

    pub const fn distro_tag(self) -> &'static str {
        match (TargetOs::host(), self) {
            (TargetOs::Windows, Self::X64) => "win-x64",
            (TargetOs::Windows, Self::Arm64) => "win-arm64",
            (TargetOs::Linux, Self::X64) => "linux-x64",
            (TargetOs::Linux, Self::Arm64) => "linux-arm64",
            (TargetOs::MacOs, Self::X64) => "macos-x64",
            (TargetOs::MacOs, Self::Arm64) => "macos-arm64",
            (TargetOs::FreeBsd, Self::X64) => "freebsd-x64",
            (TargetOs::FreeBsd, Self::Arm64) => "freebsd-arm64",
            (TargetOs::Other, Self::X64) => "unix-x64",
            (TargetOs::Other, Self::Arm64) => "unix-arm64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchExecutionMode {
    #[default]
    StrictNative,
    AllowArm64Ec,
    #[serde(alias = "allow_emulated_x64", alias = "allow_rosetta_x64")]
    AllowPrismX64,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum IsolationLevel {
    #[serde(rename = "unisolated", alias = "Unisolated", alias = "none")]
    Unisolated,
    #[serde(alias = "l0")]
    L0,
    #[default]
    #[serde(alias = "l1")]
    L1,
    #[serde(rename = "L1.5", alias = "L1_5", alias = "l1_5", alias = "l1.5")]
    L1_5,
    #[serde(alias = "l2")]
    L2,
}

impl IsolationLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unisolated => "unisolated",
            Self::L0 => "L0",
            Self::L1 => "L1",
            Self::L1_5 => "L1.5",
            Self::L2 => "L2",
        }
    }

    pub const fn abi_code(self) -> u32 {
        match self {
            Self::Unisolated => 0,
            Self::L0 => 1,
            Self::L1 => 2,
            Self::L1_5 => 3,
            Self::L2 => 4,
        }
    }
}

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid capability expression: {0}")]
    InvalidCapability(String),
    #[error("path violates namespace safety rule: {0}")]
    UnsafeWindowsPath(String),
    #[error("failed to read binary header: {0}")]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    use serde::de::value::{Error as DeValueError, StrDeserializer};
    use serde::ser::{self, Impossible, Serializer};

    #[derive(Debug)]
    struct UnitSerError(String);

    impl std::fmt::Display for UnitSerError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl std::error::Error for UnitSerError {}

    impl ser::Error for UnitSerError {
        fn custom<T: std::fmt::Display>(msg: T) -> Self {
            Self(msg.to_string())
        }
    }

    struct UnitVariantSerializer;

    impl Serializer for UnitVariantSerializer {
        type Ok = String;
        type Error = UnitSerError;
        type SerializeSeq = Impossible<String, UnitSerError>;
        type SerializeTuple = Impossible<String, UnitSerError>;
        type SerializeTupleStruct = Impossible<String, UnitSerError>;
        type SerializeTupleVariant = Impossible<String, UnitSerError>;
        type SerializeMap = Impossible<String, UnitSerError>;
        type SerializeStruct = Impossible<String, UnitSerError>;
        type SerializeStructVariant = Impossible<String, UnitSerError>;

        fn serialize_bool(self, _v: bool) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_i8(self, _v: i8) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_i16(self, _v: i16) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_i32(self, _v: i32) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_i64(self, _v: i64) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_u8(self, _v: u8) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_u16(self, _v: u16) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_u32(self, _v: u32) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_u64(self, _v: u64) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_f32(self, _v: f32) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_f64(self, _v: f64) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_char(self, _v: char) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_str(self, _v: &str) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_bytes(self, _v: &[u8]) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_some<T: ?Sized + Serialize>(
            self,
            _value: &T,
        ) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_unit_struct(self, _name: &'static str) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_unit_variant(
            self,
            _name: &'static str,
            _variant_index: u32,
            variant: &'static str,
        ) -> Result<Self::Ok, Self::Error> {
            Ok(variant.to_string())
        }
        fn serialize_newtype_struct<T: ?Sized + Serialize>(
            self,
            _name: &'static str,
            _value: &T,
        ) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_newtype_variant<T: ?Sized + Serialize>(
            self,
            _name: &'static str,
            _variant_index: u32,
            _variant: &'static str,
            _value: &T,
        ) -> Result<Self::Ok, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_tuple_struct(
            self,
            _name: &'static str,
            _len: usize,
        ) -> Result<Self::SerializeTupleStruct, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_tuple_variant(
            self,
            _name: &'static str,
            _variant_index: u32,
            _variant: &'static str,
            _len: usize,
        ) -> Result<Self::SerializeTupleVariant, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_struct(
            self,
            _name: &'static str,
            _len: usize,
        ) -> Result<Self::SerializeStruct, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
        fn serialize_struct_variant(
            self,
            _name: &'static str,
            _variant_index: u32,
            _variant: &'static str,
            _len: usize,
        ) -> Result<Self::SerializeStructVariant, Self::Error> {
            Err(UnitSerError("unsupported".into()))
        }
    }

    fn de_isolation(raw: &str) -> Result<IsolationLevel, DeValueError> {
        IsolationLevel::deserialize(StrDeserializer::<DeValueError>::new(raw))
    }

    #[test]
    fn isolation_level_unisolated_serde_rename_and_legacy_aliases() {
        assert_eq!(
            IsolationLevel::Unisolated
                .serialize(UnitVariantSerializer)
                .unwrap(),
            "unisolated"
        );
        assert_eq!(
            IsolationLevel::L1_5
                .serialize(UnitVariantSerializer)
                .unwrap(),
            "L1.5"
        );
        assert_eq!(
            de_isolation("unisolated").unwrap(),
            IsolationLevel::Unisolated
        );
        assert_eq!(
            de_isolation("Unisolated").unwrap(),
            IsolationLevel::Unisolated
        );
        assert_eq!(de_isolation("none").unwrap(), IsolationLevel::Unisolated);
        assert_eq!(de_isolation("L0").unwrap(), IsolationLevel::L0);
        assert_eq!(de_isolation("L1.5").unwrap(), IsolationLevel::L1_5);
        assert_eq!(de_isolation("L2").unwrap(), IsolationLevel::L2);
    }
}
