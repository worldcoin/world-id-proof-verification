use std::{collections::BTreeMap, str::FromStr, sync::Arc};

use api_types::ChallengeType;
use serde::{
    de::{MapAccess, Visitor},
    Deserialize, Deserializer,
};

use super::access_token_issuer::valid_grant;

/// Authorization policy selected by the stored access challenge type.
#[derive(Clone, Debug, Default)]
pub struct AccessTokenGrants(Arc<BTreeMap<ChallengeType, AccessTokenGrant>>);

#[derive(Clone, Debug)]
pub struct AccessTokenGrant {
    pub(crate) audiences: Vec<String>,
    pub(crate) scope: String,
    revision: String,
}

impl AccessTokenGrant {
    pub fn revision(&self) -> &str {
        &self.revision
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantInput {
    audiences: Vec<String>,
    scopes: Vec<String>,
}

impl AccessTokenGrants {
    pub fn get(&self, challenge_type: &ChallengeType) -> Option<&AccessTokenGrant> {
        self.0.get(challenge_type)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&ChallengeType, &AccessTokenGrant)> {
        self.0.iter()
    }
}

impl FromStr for AccessTokenGrants {
    type Err = String;

    fn from_str(json: &str) -> Result<Self, Self::Err> {
        let inputs: GrantInputs = serde_json::from_str(json).map_err(|error| error.to_string())?;
        let mut grants = BTreeMap::new();
        for (name, input) in inputs.0 {
            let challenge_type = name
                .parse::<ChallengeType>()
                .map_err(|error| error.to_string())?;
            if !matches!(challenge_type, ChallengeType::Access(_)) {
                return Err(format!("{name} is not an access challenge type"));
            }
            let audiences = validated_values(input.audiences, &name, "audiences")?;
            let scopes = validated_values(input.scopes, &name, "scopes")?;
            let scope = scopes.join(" ");
            let normalized = serde_json::to_vec(&(name.as_str(), &audiences, &scopes))
                .map_err(|error| error.to_string())?;
            let revision = hex::encode(openssl::sha::sha256(&normalized));
            grants.insert(
                challenge_type,
                AccessTokenGrant {
                    audiences,
                    scope,
                    revision,
                },
            );
        }
        Ok(Self(Arc::new(grants)))
    }
}

fn validated_values(
    mut values: Vec<String>,
    name: &str,
    field: &str,
) -> Result<Vec<String>, String> {
    if values.is_empty() || values.iter().any(|value| !valid_grant(value)) {
        return Err(format!("invalid {field} for access challenge {name}"));
    }
    values.sort();
    if values.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(format!("duplicate {field} for access challenge {name}"));
    }
    Ok(values)
}

/// A custom map visitor retains duplicate-key detection, which serde_json::Value
/// would otherwise erase before the authorization policy is validated.
struct GrantInputs(BTreeMap<String, GrantInput>);

impl<'de> Deserialize<'de> for GrantInputs {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct GrantsVisitor;
        impl<'de> Visitor<'de> for GrantsVisitor {
            type Value = GrantInputs;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("an object mapping access challenge types to grants")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut grants = BTreeMap::new();
                while let Some((name, grant)) = map.next_entry::<String, GrantInput>()? {
                    if grants.insert(name.clone(), grant).is_some() {
                        return Err(serde::de::Error::custom(format!("duplicate grant {name}")));
                    }
                }
                Ok(GrantInputs(grants))
            }
        }
        deserializer.deserialize_map(GrantsVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_migration_grant_and_normalizes_order_for_revision() {
        let a: AccessTokenGrants =
            r#"{"migration_access":{"audiences":["b","a"],"scopes":["write","read"]}}"#
                .parse()
                .unwrap();
        let b: AccessTokenGrants =
            r#"{"migration_access":{"audiences":["a","b"],"scopes":["read","write"]}}"#
                .parse()
                .unwrap();
        let kind: ChallengeType = "migration_access".parse().unwrap();
        let grant = a.get(&kind).unwrap();
        assert_eq!(grant.audiences, ["a", "b"]);
        assert_eq!(grant.scope, "read write");
        assert_eq!(grant.revision, b.get(&kind).unwrap().revision);
        assert_eq!(grant.revision.len(), 64);
    }

    #[test]
    fn revision_changes_when_permissions_change() {
        let a: AccessTokenGrants = r#"{"migration_access":{"audiences":["a"],"scopes":["read"]}}"#
            .parse()
            .unwrap();
        let b: AccessTokenGrants = r#"{"migration_access":{"audiences":["a"],"scopes":["write"]}}"#
            .parse()
            .unwrap();
        let kind: ChallengeType = "migration_access".parse().unwrap();
        assert_ne!(
            a.get(&kind).unwrap().revision,
            b.get(&kind).unwrap().revision
        );
    }

    #[test]
    fn rejects_invalid_authorization_configuration() {
        for json in [
            r#"{"migration_access":{"audiences":[],"scopes":["migration"]}}"#,
            r#"{"migration_access":{"audiences":["a","a"],"scopes":["migration"]}}"#,
            r#"{"migration_access":{"audiences":["a"],"scopes":["migration","migration"]}}"#,
            r#"{"migration_access":{"audiences":["*"],"scopes":["migration"]}}"#,
            r#"{"migration_access":{"audiences":["a"],"scopes":["migration"],"extra":true}}"#,
            r#"{"enrollment":{"audiences":["a"],"scopes":["migration"]}}"#,
            r#"{"migration_access":{"audiences":["a"],"scopes":["migration"]},"migration_access":{"audiences":["b"],"scopes":["migration"]}}"#,
        ] {
            assert!(
                json.parse::<AccessTokenGrants>().is_err(),
                "accepted {json}"
            );
        }
    }
}
