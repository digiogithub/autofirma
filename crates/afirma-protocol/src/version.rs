//! Protocol versions (`v=`, `ver=`) as in `ProtocolVersion.java`.

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProtocolVersion {
    pub major: u32,
    pub minor: u32,
}

impl ProtocolVersion {
    pub const V0: Self = Self { major: 0, minor: 0 };
    pub const V4_1: Self = Self { major: 4, minor: 1 };
    pub const SUPPORTED_MAJORS: [u32; 4] = [1, 2, 3, 4];

    /// `"N"` or `"N.M"`; anything else is version 0.
    pub fn parse(s: &str) -> Self {
        let s = s.trim();
        let (a, b) = s.split_once('.').unwrap_or((s, "0"));
        match (a.parse(), b.parse()) {
            (Ok(major), Ok(minor)) => Self { major, minor },
            _ => Self::V0,
        }
    }

    /// `jvc > 3` with `v=4` upgrades to 4.1 (`ProtocolInvocationLauncher`).
    pub fn with_jvc(self, jvc: u32) -> Self {
        if jvc > 3 && self.major == 4 && self.minor == 0 {
            Self::V4_1
        } else {
            self
        }
    }

    /// Major-version compatibility (`isCompatibleWith`).
    pub fn is_supported(self) -> bool {
        Self::SUPPORTED_MAJORS.contains(&self.major)
    }

    pub fn supports(self, other: Self) -> bool {
        self >= other
    }
}

impl std::fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}
