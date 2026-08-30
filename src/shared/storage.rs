use sled::Db;
use std::path::Path;

use super::error::BurpResult;
use super::http_types::HttpFlow;

/// Storage engine basado en Sled para persistir proyectos de Burpi.
///
/// Almacena flows de tráfico, findings de scan, y configuración por proyecto.
pub struct ProjectStorage {
    db: Db,
    flows_tree: sled::Tree,
    findings_tree: sled::Tree,
    config_tree: sled::Tree,
}

impl ProjectStorage {
    /// Abre (o crea) un proyecto en la ruta indicada.
    pub fn open(path: &Path) -> BurpResult<Self> {
        let db = sled::open(path)?;
        let flows_tree = db.open_tree("flows")?;
        let findings_tree = db.open_tree("findings")?;
        let config_tree = db.open_tree("config")?;

        Ok(Self {
            db,
            flows_tree,
            findings_tree,
            config_tree,
        })
    }

    // -- Flows --

    /// Guarda un flow (request + response) en el storage.
    pub fn save_flow(&self, flow: &HttpFlow) -> BurpResult<()> {
        let key = flow.id.to_string();
        let value = serde_json::to_vec(flow)?;
        self.flows_tree.insert(key.as_bytes(), value)?;
        Ok(())
    }

    /// Recupera un flow por su ID.
    pub fn get_flow(&self, id: &str) -> BurpResult<Option<HttpFlow>> {
        match self.flows_tree.get(id.as_bytes())? {
            Some(data) => {
                let flow: HttpFlow = serde_json::from_slice(&data)?;
                Ok(Some(flow))
            }
            None => Ok(None),
        }
    }

    /// Lista los últimos `limit` flows (ordenados por inserción).
    pub fn list_flows(&self, limit: usize) -> BurpResult<Vec<HttpFlow>> {
        let mut flows = Vec::new();
        for entry in self.flows_tree.iter().take(limit) {
            let (_, value) = entry?;
            let flow: HttpFlow = serde_json::from_slice(&value)?;
            flows.push(flow);
        }
        Ok(flows)
    }

    /// Retorna el número total de flows almacenados.
    pub fn flow_count(&self) -> usize {
        self.flows_tree.len()
    }

    /// Elimina todos los flows.
    pub fn clear_flows(&self) -> BurpResult<()> {
        self.flows_tree.clear()?;
        Ok(())
    }

    // -- Findings --

    /// Guarda un finding como JSON crudo (genérico para diferentes tipos).
    pub fn save_finding(&self, id: &str, finding_json: &[u8]) -> BurpResult<()> {
        self.findings_tree.insert(id.as_bytes(), finding_json)?;
        Ok(())
    }

    /// Recupera un finding por ID.
    pub fn get_finding(&self, id: &str) -> BurpResult<Option<Vec<u8>>> {
        match self.findings_tree.get(id.as_bytes())? {
            Some(data) => Ok(Some(data.to_vec())),
            None => Ok(None),
        }
    }

    /// Lista todos los findings (como JSON crudo).
    pub fn list_findings(&self) -> BurpResult<Vec<(String, Vec<u8>)>> {
        let mut findings = Vec::new();
        for entry in self.findings_tree.iter() {
            let (key, value) = entry?;
            let id = String::from_utf8_lossy(&key).to_string();
            findings.push((id, value.to_vec()));
        }
        Ok(findings)
    }

    /// Retorna el número total de findings.
    pub fn finding_count(&self) -> usize {
        self.findings_tree.len()
    }

    // -- Config --

    /// Guarda un valor de configuración (key-value).
    pub fn set_config(&self, key: &str, value: &str) -> BurpResult<()> {
        self.config_tree.insert(key.as_bytes(), value.as_bytes())?;
        Ok(())
    }

    /// Recupera un valor de configuración.
    pub fn get_config(&self, key: &str) -> BurpResult<Option<String>> {
        match self.config_tree.get(key.as_bytes())? {
            Some(data) => Ok(Some(String::from_utf8_lossy(&data).to_string())),
            None => Ok(None),
        }
    }

    // -- Utilidades --

    /// Hace flush explícito del storage a disco.
    pub fn flush(&self) -> BurpResult<()> {
        self.db.flush()?;
        Ok(())
    }

    /// Retorna el tamaño approximado del storage en bytes.
    pub fn size_on_disk(&self) -> u64 {
        self.db.size_on_disk().unwrap_or(0)
    }
}

impl std::fmt::Debug for ProjectStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectStorage")
            .field("flows", &self.flow_count())
            .field("findings", &self.finding_count())
            .field("size_bytes", &self.size_on_disk())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::http_types::*;
    use chrono::Utc;
    use uuid::Uuid;

    fn test_flow() -> HttpFlow {
        HttpFlow {
            id: Uuid::new_v4(),
            request: HttpRequest {
                id: Uuid::new_v4(),
                method: HttpMethod::Get,
                url: url::Url::parse("http://example.com/test").unwrap(),
                headers: Default::default(),
                body: None,
                timestamp: Utc::now(),
                source: RequestSource::Proxy,
            },
            response: Some(HttpResponse {
                status_code: 200,
                headers: Default::default(),
                body: Some(bytes::Bytes::from("OK")),
                timestamp: Utc::now(),
                content_length: Some(2),
                content_type: Some("text/plain".into()),
            }),
            elapsed_ms: Some(42),
            tags: vec!["test".into()],
            notes: None,
        }
    }

    #[test]
    fn save_and_retrieve_flow() {
        let dir = tempfile::tempdir().unwrap();
        let storage = ProjectStorage::open(dir.path()).unwrap();
        let flow = test_flow();

        storage.save_flow(&flow).unwrap();
        let retrieved = storage.get_flow(&flow.id.to_string()).unwrap().unwrap();

        assert_eq!(retrieved.id, flow.id);
        assert_eq!(retrieved.request.method, HttpMethod::Get);
        assert_eq!(retrieved.response.as_ref().unwrap().status_code, 200);
    }

    #[test]
    fn list_flows() {
        let dir = tempfile::tempdir().unwrap();
        let storage = ProjectStorage::open(dir.path()).unwrap();

        for i in 0..5 {
            let mut flow = test_flow();
            flow.request.url = url::Url::parse(&format!("http://example.com/{i}")).unwrap();
            storage.save_flow(&flow).unwrap();
        }

        let flows = storage.list_flows(10).unwrap();
        assert_eq!(flows.len(), 5);
        assert_eq!(storage.flow_count(), 5);
    }

    #[test]
    fn flow_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let storage = ProjectStorage::open(dir.path()).unwrap();
        assert!(storage.get_flow("nonexistent").unwrap().is_none());
    }

    #[test]
    fn clear_flows() {
        let dir = tempfile::tempdir().unwrap();
        let storage = ProjectStorage::open(dir.path()).unwrap();
        storage.save_flow(&test_flow()).unwrap();
        assert_eq!(storage.flow_count(), 1);

        storage.clear_flows().unwrap();
        assert_eq!(storage.flow_count(), 0);
    }

    #[test]
    fn save_and_retrieve_finding() {
        let dir = tempfile::tempdir().unwrap();
        let storage = ProjectStorage::open(dir.path()).unwrap();

        let finding_json = br#"{"id":"abc","severity":"high","title":"XSS"}"#;
        storage.save_finding("abc", finding_json).unwrap();

        let retrieved = storage.get_finding("abc").unwrap().unwrap();
        assert_eq!(retrieved, finding_json);
    }

    #[test]
    fn config_operations() {
        let dir = tempfile::tempdir().unwrap();
        let storage = ProjectStorage::open(dir.path()).unwrap();

        storage
            .set_config("last_target", "https://example.com")
            .unwrap();
        let value = storage.get_config("last_target").unwrap().unwrap();
        assert_eq!(value, "https://example.com");

        assert!(storage.get_config("nonexistent").unwrap().is_none());
    }

    #[test]
    fn storage_debug() {
        let dir = tempfile::tempdir().unwrap();
        let storage = ProjectStorage::open(dir.path()).unwrap();
        let debug_str = format!("{:?}", storage);
        assert!(debug_str.contains("ProjectStorage"));
    }

    #[test]
    fn list_findings_multiple() {
        let dir = tempfile::tempdir().unwrap();
        let storage = ProjectStorage::open(dir.path()).unwrap();

        storage.save_finding("f1", b"finding1").unwrap();
        storage.save_finding("f2", b"finding2").unwrap();
        storage.save_finding("f3", b"finding3").unwrap();

        let findings = storage.list_findings().unwrap();
        assert_eq!(findings.len(), 3);

        let ids: Vec<&str> = findings.iter().map(|(id, _)| id.as_str()).collect();
        assert!(ids.contains(&"f1"));
        assert!(ids.contains(&"f2"));
        assert!(ids.contains(&"f3"));
    }

    #[test]
    fn finding_count_after_operations() {
        let dir = tempfile::tempdir().unwrap();
        let storage = ProjectStorage::open(dir.path()).unwrap();

        assert_eq!(storage.finding_count(), 0);

        storage.save_finding("f1", b"data1").unwrap();
        storage.save_finding("f2", b"data2").unwrap();
        assert_eq!(storage.finding_count(), 2);

        // Overwrite existing finding
        storage.save_finding("f1", b"data1_updated").unwrap();
        assert_eq!(storage.finding_count(), 2);
        let val = storage.get_finding("f1").unwrap().unwrap();
        assert_eq!(val, b"data1_updated");
    }

    #[test]
    fn flush_does_not_panic() {
        let dir = tempfile::tempdir().unwrap();
        let storage = ProjectStorage::open(dir.path()).unwrap();
        storage.save_flow(&test_flow()).unwrap();
        storage.flush().unwrap();
    }

    #[test]
    fn size_on_disk_nonzero_after_save() {
        let dir = tempfile::tempdir().unwrap();
        let storage = ProjectStorage::open(dir.path()).unwrap();
        storage.save_flow(&test_flow()).unwrap();
        storage.flush().unwrap();
        let size = storage.size_on_disk();
        assert!(size > 0, "size_on_disk should be > 0 after saving data");
    }

    #[test]
    fn overwrite_flow() {
        let dir = tempfile::tempdir().unwrap();
        let storage = ProjectStorage::open(dir.path()).unwrap();

        let mut flow = test_flow();
        let id = flow.id.to_string();
        storage.save_flow(&flow).unwrap();

        // Modify and re-save with same ID
        flow.tags = vec!["updated".into()];
        storage.save_flow(&flow).unwrap();

        let retrieved = storage.get_flow(&id).unwrap().unwrap();
        assert_eq!(retrieved.tags, vec!["updated"]);
        assert_eq!(storage.flow_count(), 1);
    }

    #[test]
    fn list_flows_zero_limit() {
        let dir = tempfile::tempdir().unwrap();
        let storage = ProjectStorage::open(dir.path()).unwrap();
        storage.save_flow(&test_flow()).unwrap();

        let flows = storage.list_flows(0).unwrap();
        assert_eq!(flows.len(), 0);
    }

    #[test]
    fn list_flows_empty_storage() {
        let dir = tempfile::tempdir().unwrap();
        let storage = ProjectStorage::open(dir.path()).unwrap();

        let flows = storage.list_flows(10).unwrap();
        assert_eq!(flows.len(), 0);
        assert_eq!(storage.flow_count(), 0);
    }

    #[test]
    fn get_flow_nonexistent_id() {
        let dir = tempfile::tempdir().unwrap();
        let storage = ProjectStorage::open(dir.path()).unwrap();

        let result = storage
            .get_flow("00000000-0000-0000-0000-000000000000")
            .unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn get_finding_nonexistent_id() {
        let dir = tempfile::tempdir().unwrap();
        let storage = ProjectStorage::open(dir.path()).unwrap();

        let result = storage.get_finding("nonexistent").unwrap();
        assert!(result.is_none());
    }
}
