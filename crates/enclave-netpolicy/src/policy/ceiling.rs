use super::*;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RawCeiling {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub cidrs: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ceiling {
    pub domains: Vec<DomainPattern>,
    pub cidrs: Vec<CidrRule>,
}

impl Ceiling {
    pub fn parse(raw: RawCeiling, admin: AdminFlags) -> Result<Self, PolicyError> {
        let mut domains = Vec::with_capacity(raw.domains.len());
        for pattern in &raw.domains {
            let parsed = DomainPattern::parse(pattern).map_err(PolicyError::Domain)?;
            check_wildcard_safety(&parsed, admin)?;
            domains.push(parsed);
        }
        let mut cidrs = Vec::with_capacity(raw.cidrs.len());
        for cidr in &raw.cidrs {
            cidrs.push(CidrRule::parse(cidr).map_err(PolicyError::Cidr)?);
        }
        Ok(Self { domains, cidrs })
    }

    pub fn is_empty(&self) -> bool {
        self.domains.is_empty() && self.cidrs.is_empty()
    }
}
