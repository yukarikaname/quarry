//! Maps a parsed AXML AndroidManifest.xml to the manifest table model.
//!
//! Extracts what triage queries need: identity (package/version/SDK range),
//! permissions, components with their exported/permission flags, intent
//! filters (actions, categories, data matchers) and meta-data.

use crate::android::axml::{self, AttrValue, AxmlElement};
use crate::error::{QuarryError, Result};

const COMPONENT_KINDS: [&str; 5] = [
    "activity",
    "activity-alias",
    "service",
    "receiver",
    "provider",
];

#[derive(Debug)]
pub struct ManifestDoc {
    pub package: Option<String>,
    pub version_code: Option<i64>,
    pub version_name: Option<String>,
    pub debuggable: Option<bool>,
    pub min_sdk: Option<i64>,
    pub target_sdk: Option<i64>,
    pub max_sdk: Option<i64>,
    pub permissions: Vec<Permission>,
    pub components: Vec<Component>,
    pub metadata: Vec<Metadata>,
    pub query_intents: Vec<QueryIntentEntry>,
}

#[derive(Debug)]
pub struct Permission {
    pub name: String,
    pub max_sdk: Option<i64>,
}

#[derive(Debug)]
pub struct Component {
    /// activity, activity-alias, service, receiver or provider.
    pub kind: String,
    /// Line in the original manifest XML, when the compiler kept it.
    pub line: u32,
    pub name: String,
    pub exported: Option<bool>,
    pub permission: Option<String>,
    pub process: Option<String>,
    pub enabled: Option<bool>,
    pub authorities: Option<String>,
    pub filters: Vec<Filter>,
}

#[derive(Debug)]
pub struct Filter {
    pub actions: Vec<String>,
    pub categories: Vec<String>,
    pub datas: Vec<DataAttr>,
}

#[derive(Debug, Default)]
pub struct DataAttr {
    pub scheme: Option<String>,
    pub host: Option<String>,
    pub port: Option<String>,
    pub path: Option<String>,
    pub path_pattern: Option<String>,
    pub path_prefix: Option<String>,
    pub mime_type: Option<String>,
}

#[derive(Debug)]
pub struct Metadata {
    /// "manifest", "application", or the owning component's kind.
    pub owner_kind: String,
    /// Index into `ManifestDoc::components`; None for non-component owners.
    pub owner_ordinal: Option<u32>,
    pub name: String,
    pub value: Option<String>,
}

/// One entry of a `<queries><intent>` element (Android 11+ package
/// visibility): which actions/categories/data this app may see.
#[derive(Debug)]
pub struct QueryIntentEntry {
    /// Index of the enclosing `<intent>` within `<queries>`.
    pub intent_ordinal: u32,
    pub ordinal: u32,
    /// "action", "category" or "data".
    pub kind: String,
    /// Action/category name, or semicolon-joined `key=value` data attrs.
    pub value: String,
}

pub fn parse_manifest(bytes: &[u8]) -> Result<ManifestDoc> {
    let document = axml::parse(bytes)?;
    let root = document
        .elements
        .iter()
        .find(|element| element.kind == "manifest")
        .ok_or_else(|| QuarryError("AXML document has no manifest element".into()))?;
    let mut doc = ManifestDoc {
        package: attr_str(root, "package"),
        version_code: attr_int(root, "android:versionCode"),
        version_name: attr_str(root, "android:versionName"),
        debuggable: attr_bool(root, "android:debuggable"),
        min_sdk: None,
        target_sdk: None,
        max_sdk: None,
        permissions: Vec::new(),
        components: Vec::new(),
        metadata: Vec::new(),
        query_intents: Vec::new(),
    };
    for child in &root.children {
        match child.kind.as_str() {
            "uses-sdk" => {
                doc.min_sdk = attr_int(child, "android:minSdkVersion");
                doc.target_sdk = attr_int(child, "android:targetSdkVersion");
                doc.max_sdk = attr_int(child, "android:maxSdkVersion");
            }
            "uses-permission" | "uses-permission-sdk-23" => {
                if let Some(name) = attr_str(child, "android:name") {
                    doc.permissions.push(Permission {
                        name,
                        max_sdk: attr_int(child, "android:maxSdkVersion"),
                    });
                }
            }
            "application" => {
                if doc.debuggable.is_none() {
                    doc.debuggable = attr_bool(child, "android:debuggable");
                }
                walk_application(child, &mut doc);
            }
            "meta-data" => doc.metadata.push(metadata_of(child, "manifest", None)),
            "queries" => {
                let intents: Vec<&AxmlElement> = child
                    .children
                    .iter()
                    .filter(|e| e.kind == "intent")
                    .collect();
                for (intent_ordinal, intent) in intents.iter().enumerate() {
                    doc.query_intents
                        .extend(query_intent_entries(intent_ordinal as u32, intent));
                }
            }
            _ => {}
        }
    }
    Ok(doc)
}

fn query_intent_entries(intent_ordinal: u32, intent: &AxmlElement) -> Vec<QueryIntentEntry> {
    let mut entries = Vec::new();
    for (ordinal, child) in intent.children.iter().enumerate() {
        match child.kind.as_str() {
            "action" | "category" => {
                if let Some(name) = attr_str(child, "android:name") {
                    entries.push(QueryIntentEntry {
                        intent_ordinal,
                        ordinal: ordinal as u32,
                        kind: child.kind.clone(),
                        value: name,
                    });
                }
            }
            "data" => {
                let mut pairs = Vec::new();
                for (key, value) in [
                    ("scheme", attr_str(child, "android:scheme")),
                    ("host", attr_str(child, "android:host")),
                    ("port", attr_str(child, "android:port")),
                    ("path", attr_str(child, "android:path")),
                    ("pathPattern", attr_str(child, "android:pathPattern")),
                    ("pathPrefix", attr_str(child, "android:pathPrefix")),
                    ("mimeType", attr_str(child, "android:mimeType")),
                ] {
                    if let Some(value) = value {
                        pairs.push(format!("{key}={value}"));
                    }
                }
                if !pairs.is_empty() {
                    entries.push(QueryIntentEntry {
                        intent_ordinal,
                        ordinal: ordinal as u32,
                        kind: "data".into(),
                        value: pairs.join(";"),
                    });
                }
            }
            _ => {}
        }
    }
    entries
}

fn walk_application(application: &AxmlElement, doc: &mut ManifestDoc) {
    for child in &application.children {
        if COMPONENT_KINDS.contains(&child.kind.as_str()) {
            let ordinal = doc.components.len() as u32;
            let kind = child.kind.clone();
            let mut component = Component {
                kind: kind.clone(),
                line: child.line,
                name: attr_str(child, "android:name").unwrap_or_default(),
                exported: attr_bool(child, "android:exported"),
                permission: attr_str(child, "android:permission"),
                process: attr_str(child, "android:process"),
                enabled: attr_bool(child, "android:enabled"),
                authorities: attr_str(child, "android:authorities"),
                filters: Vec::new(),
            };
            for grandchild in &child.children {
                match grandchild.kind.as_str() {
                    "intent-filter" => component.filters.push(filter_of(grandchild)),
                    "meta-data" => doc
                        .metadata
                        .push(metadata_of(grandchild, &kind, Some(ordinal))),
                    _ => {}
                }
            }
            doc.components.push(component);
        } else if child.kind == "meta-data" {
            doc.metadata.push(metadata_of(child, "application", None));
        }
    }
}

fn filter_of(element: &AxmlElement) -> Filter {
    let mut filter = Filter {
        actions: Vec::new(),
        categories: Vec::new(),
        datas: Vec::new(),
    };
    for child in &element.children {
        match child.kind.as_str() {
            "action" => {
                if let Some(name) = attr_str(child, "android:name") {
                    filter.actions.push(name);
                }
            }
            "category" => {
                if let Some(name) = attr_str(child, "android:name") {
                    filter.categories.push(name);
                }
            }
            "data" => filter.datas.push(DataAttr {
                scheme: attr_str(child, "android:scheme"),
                host: attr_str(child, "android:host"),
                port: attr_str(child, "android:port"),
                path: attr_str(child, "android:path"),
                path_pattern: attr_str(child, "android:pathPattern"),
                path_prefix: attr_str(child, "android:pathPrefix"),
                mime_type: attr_str(child, "android:mimeType"),
            }),
            _ => {}
        }
    }
    filter
}

fn metadata_of(element: &AxmlElement, owner_kind: &str, owner_ordinal: Option<u32>) -> Metadata {
    let value =
        attr_str(element, "android:value").or_else(|| match attr(element, "android:resource") {
            Some(AttrValue::Ref(id)) => Some(format!("@0x{id:08x}")),
            _ => None,
        });
    Metadata {
        owner_kind: owner_kind.to_string(),
        owner_ordinal,
        name: attr_str(element, "android:name").unwrap_or_default(),
        value,
    }
}

fn attr<'a>(element: &'a AxmlElement, name: &str) -> Option<&'a AttrValue> {
    element
        .attrs
        .iter()
        .find(|candidate| candidate.name == name)
        .map(|candidate| &candidate.value)
}

fn attr_str(element: &AxmlElement, name: &str) -> Option<String> {
    match attr(element, name) {
        Some(AttrValue::Str(value)) => Some(value.clone()),
        _ => None,
    }
}

fn attr_int(element: &AxmlElement, name: &str) -> Option<i64> {
    match attr(element, name) {
        Some(AttrValue::Int(value)) => Some(*value),
        _ => None,
    }
}

fn attr_bool(element: &AxmlElement, name: &str) -> Option<bool> {
    match attr(element, name) {
        Some(AttrValue::Bool(value)) => Some(*value),
        Some(AttrValue::Int(value)) => Some(*value != 0),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> ManifestDoc {
        let bytes = std::fs::read(format!(
            "{}/tests/fixtures/minimal_manifest.axml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        parse_manifest(&bytes).unwrap()
    }

    #[test]
    fn parses_minimal_manifest_fixture() {
        let doc = fixture();
        assert_eq!(doc.package.as_deref(), Some("com.example.minimal"));
        assert_eq!(doc.min_sdk, Some(21));
        assert_eq!(doc.target_sdk, Some(34));
        assert_eq!(doc.debuggable, Some(true));
        assert_eq!(doc.permissions.len(), 2);
        assert_eq!(doc.permissions[0].name, "android.permission.INTERNET");
        assert_eq!(doc.permissions[0].max_sdk, None);
        assert_eq!(doc.permissions[1].name, "android.permission.CAMERA");
        assert_eq!(doc.permissions[1].max_sdk, Some(32));
        assert_eq!(doc.components.len(), 3);
        let activity = &doc.components[0];
        assert_eq!(activity.kind, "activity");
        assert_eq!(activity.name, ".MainActivity");
        assert_eq!(activity.exported, Some(true));
        assert_eq!(activity.filters.len(), 1);
        assert_eq!(
            activity.filters[0].actions,
            vec![
                "android.intent.action.MAIN".to_string(),
                "android.intent.action.VIEW".to_string()
            ]
        );
        assert_eq!(
            activity.filters[0].categories,
            vec!["android.intent.category.LAUNCHER".to_string()]
        );
        let data = &activity.filters[0].datas[0];
        assert_eq!(data.scheme.as_deref(), Some("https"));
        assert_eq!(data.host.as_deref(), Some("example.com"));
        assert_eq!(data.path_prefix.as_deref(), Some("/app"));
        assert_eq!(doc.components[1].kind, "service");
        assert_eq!(doc.components[1].name, ".BgService");
        assert_eq!(doc.components[1].exported, Some(false));
        let provider = &doc.components[2];
        assert_eq!(provider.kind, "provider");
        assert_eq!(
            provider.authorities.as_deref(),
            Some("com.example.minimal.files")
        );
        assert_eq!(doc.metadata.len(), 1);
        assert_eq!(doc.metadata[0].owner_kind, "application");
        assert_eq!(doc.metadata[0].owner_ordinal, None);
        assert_eq!(doc.metadata[0].name, "com.example.api_key");
        assert_eq!(doc.metadata[0].value.as_deref(), Some("SECRET123"));
        // <queries><intent> package-visibility entries.
        assert_eq!(doc.query_intents.len(), 3);
        assert_eq!(doc.query_intents[0].intent_ordinal, 0);
        assert_eq!(doc.query_intents[0].kind, "action");
        assert_eq!(doc.query_intents[0].value, "android.intent.action.VIEW");
        assert_eq!(doc.query_intents[1].kind, "data");
        assert_eq!(doc.query_intents[1].value, "scheme=https;host=example.com");
        assert_eq!(doc.query_intents[2].intent_ordinal, 1);
        assert_eq!(doc.query_intents[2].kind, "action");
        assert_eq!(doc.query_intents[2].value, "android.intent.action.SEND");
    }

    #[test]
    fn rejects_non_axml_input() {
        let error = parse_manifest(b"not an axml file at all, really").unwrap_err();
        assert!(error.to_string().contains("AXML"), "{error}");
    }
}
