//! APIs the configuration declares (AEGIS ADR-157, Update of 2026-12-30, R9).

use std::path::PathBuf;

use async_trait::async_trait;

use crate::domain::{
    ApiSpec, ApiSpecId, ApiSpecRepository, ApiSpecSummary, SealGatewayConfigManifest, SpecForCalls,
};
use crate::infrastructure::declared_apis::{declared_apis, sync_declared_apis};
use crate::infrastructure::errors::GatewayError;
use crate::infrastructure::persistence::sqlite::SqliteStore;

const ID: &str = "5b0f7a52-3c1d-4e6f-8a9b-0c1d2e3f4a5b";
const TEXT: &str =
    "openapi: 3.0.0\npaths:\n  /sites/{site}:\n    get: { operationId: sites/get }\n";

/// A folder with a configuration that declares one API, and its text beside it.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("gw-apis-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("hosting.yaml"), TEXT).expect("the text");
        Self(dir)
    }

    fn declaring(&self, entries: &str) -> SealGatewayConfigManifest {
        let path = self.0.join("gateway.yaml");
        let yaml = format!("apiVersion: seal.100monkeys.ai/v1\nkind: SealGatewayConfig\nmetadata: {{ name: g }}\nspec:\n  apis:\n{entries}");
        std::fs::write(&path, yaml).expect("the configuration");
        SealGatewayConfigManifest::from_yaml_file(&path).expect("parses")
    }

    async fn store(&self) -> SqliteStore {
        let url = format!("sqlite://{}", self.0.join("gateway.db").display());
        SqliteStore::new(&url).await.expect("a store")
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn entry(id: &str, name: &str, address: &str, credential: &str, text: &str) -> String {
    format!("    - id: {id}\n      name: {name}\n      base_url: {address}\n      credential_path: {credential}\n      openapi: {text}\n")
}

fn hosting(address: &str) -> String {
    let credential = "{ UserBound: { provider: hosting } }";
    entry(ID, "hosting", address, credential, "hosting.yaml")
}

#[tokio::test]
async fn a_declared_api_is_stored_for_everybody_under_its_id() {
    let folder = Folder::new();
    let store = folder.store().await;
    let manifest = folder.declaring(&hosting("https://api.example.test"));
    let declared = declared_apis(&manifest.spec.apis).expect("declared");
    // The second start finds it as it is.
    for _ in 0..2 {
        let refused = sync_declared_apis(&store, &store, &declared).await;
        assert_eq!(refused, Vec::<String>::new());
    }
    let id = ApiSpecId(ID.parse().unwrap());
    let stored = store.find_by_id(id).await.unwrap().expect("stored");
    assert_eq!(stored.tenant_id, None);
    assert_eq!(stored.operations["sites/get"].method, "GET");
}

#[tokio::test]
async fn an_id_stands_for_one_text() {
    let folder = Folder::new();
    let store = folder.store().await;
    let first = folder.declaring(&hosting("https://api.example.test"));
    let first = declared_apis(&first.spec.apis).unwrap();
    sync_declared_apis(&store, &store, &first).await;

    let other_address = folder.declaring(&hosting("https://other.example.test"));
    let other_address = declared_apis(&other_address.spec.apis).unwrap();
    std::fs::write(
        folder.0.join("hosting.yaml"),
        TEXT.replace("sites/get", "sites/read"),
    )
    .unwrap();
    let other_text = folder.declaring(&hosting("https://api.example.test"));
    let other_text = declared_apis(&other_text.spec.apis).unwrap();
    for other in [other_address, other_text] {
        let refused = sync_declared_apis(&store, &store, &other).await;
        assert!(refused.len() == 1 && refused[0].contains(ID), "{refused:?}");
        let id = ApiSpecId(ID.parse().unwrap());
        let stored = store.find_by_id(id).await.unwrap().unwrap();
        assert_eq!(stored.base_url, "https://api.example.test");
        assert!(stored.operations.contains_key("sites/get"));
    }
}

/// The store as one gateway sees it while another one starts: the other's API
/// is stored right after this one looked for it.
struct StartedTogether {
    store: SqliteStore,
    others: tokio::sync::Mutex<Option<ApiSpec>>,
}

impl StartedTogether {
    async fn the_other_stores(&self) {
        if let Some(api) = self.others.lock().await.take() {
            self.store.save(api).await.expect("the other's is stored");
        }
    }
}

#[async_trait]
impl ApiSpecRepository for StartedTogether {
    async fn save(&self, spec: ApiSpec) -> Result<(), GatewayError> {
        self.store.save(spec).await
    }
    async fn insert(&self, spec: ApiSpec) -> Result<bool, GatewayError> {
        self.the_other_stores().await;
        self.store.insert(spec).await
    }
    async fn find_by_id(&self, id: ApiSpecId) -> Result<Option<ApiSpec>, GatewayError> {
        let found = self.store.find_by_id(id).await;
        self.the_other_stores().await;
        found
    }
    async fn find_for_calls(&self, id: ApiSpecId) -> Result<Option<SpecForCalls>, GatewayError> {
        self.store.find_for_calls(id).await
    }
    async fn find_by_source_url(&self, url: &str) -> Result<Option<SpecForCalls>, GatewayError> {
        self.store.find_by_source_url(url).await
    }
    async fn list_for_tenant(
        &self,
        tenant_id: Option<&str>,
    ) -> Result<Vec<ApiSpecSummary>, GatewayError> {
        ApiSpecRepository::list_for_tenant(&self.store, tenant_id).await
    }
    async fn delete(&self, id: ApiSpecId) -> Result<(), GatewayError> {
        ApiSpecRepository::delete(&self.store, id).await
    }
}

#[tokio::test]
async fn of_two_gateways_that_start_together_the_first_text_stays() {
    let folder = Folder::new();
    let read = |address: &str| {
        let manifest = folder.declaring(&hosting(address));
        declared_apis(&manifest.spec.apis).expect("declared")
    };
    let others = read("https://other.example.test").remove(0);
    let declared = read("https://api.example.test");
    let together = StartedTogether {
        store: folder.store().await,
        others: tokio::sync::Mutex::new(Some(others)),
    };
    let refused = sync_declared_apis(&together, &together.store, &declared).await;
    assert!(refused.len() == 1 && refused[0].contains(ID), "{refused:?}");
    let id = ApiSpecId(ID.parse().unwrap());
    let stored = together.store.find_by_id(id).await.unwrap().unwrap();
    assert_eq!(stored.base_url, "https://other.example.test");
}

#[test]
fn a_declaration_that_cannot_hold_is_refused_at_the_start() {
    let folder = Folder::new();
    let https = "https://api.example.test";
    let bound = "{ UserBound: { provider: hosting } }";
    let own = "{ StaticRef: { key: platform/hosting } }";
    let twice = hosting(https) + &hosting(https);
    for (entries, needle) in [
        (hosting("http://api.example.test"), "https"),
        (
            entry(ID, "hosting", https, own, "hosting.yaml"),
            "UserBound",
        ),
        (entry(ID, "hosting", https, bound, "none.yaml"), "none.yaml"),
        (twice, "twice"),
    ] {
        let manifest = folder.declaring(&entries);
        let why = declared_apis(&manifest.spec.apis).expect_err(needle);
        assert!(why.contains(needle), "{needle}: {why}");
    }
}
