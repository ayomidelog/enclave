use super::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RawListReference {
    #[serde(rename = "use")]
    pub reference: String,
    pub action: Action,
    #[serde(default)]
    pub exceptions: Vec<String>,
    /// Category selection: only entries carrying one of these count.
    /// Empty selects everything in the list.
    #[serde(default)]
    pub categories: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListReference {
    pub reference: String,
    pub action: Action,
    pub exceptions: Vec<DomainPattern>,
    pub categories: Vec<String>,
}

impl ListReference {
    pub fn parse(raw: RawListReference, admin: AdminFlags) -> Result<Self, PolicyError> {
        if raw.reference.is_empty() || !raw.reference.contains('@') {
            return Err(PolicyError::BadListReference(raw.reference));
        }
        let mut exceptions = Vec::with_capacity(raw.exceptions.len());
        for pattern in &raw.exceptions {
            let parsed = DomainPattern::parse(pattern).map_err(PolicyError::Domain)?;
            check_wildcard_safety(&parsed, admin)?;
            exceptions.push(parsed);
        }
        let mut categories = raw.categories;
        categories.sort();
        categories.dedup();
        Ok(Self {
            reference: raw.reference,
            action: raw.action,
            exceptions,
            categories,
        })
    }
}
