use tempfile::TempDir;

use burpi_lib::shared::http_types::{
    HttpFlow, HttpMethod, HttpRequest, HttpResponse, RequestSource,
};
use burpi_lib::shared::storage::ProjectStorage;

fn make_flow(id: &str) -> HttpFlow {
    HttpFlow {
        id: uuid::Uuid::new_v4(),
        request: HttpRequest {
            id: uuid::Uuid::new_v4(),
            method: HttpMethod::Get,
            url: url::Url::parse(&format!("http://example.com/{id}")).unwrap(),
            headers: Default::default(),
            body: None,
            timestamp: chrono::Utc::now(),
            source: RequestSource::Proxy,
        },
        response: Some(HttpResponse {
            status_code: 200,
            headers: Default::default(),
            body: Some(bytes::Bytes::from(format!("body-{id}"))),
            timestamp: chrono::Utc::now(),
            content_length: Some(6),
            content_type: Some("text/plain".into()),
        }),
        elapsed_ms: Some(100),
        tags: vec!["test".into()],
        notes: None,
    }
}

#[test]
fn storage_save_and_retrieve_flow() {
    let temp_dir = TempDir::new().unwrap();
    let storage = ProjectStorage::open(temp_dir.path()).unwrap();

    let flow = make_flow("alpha");
    let flow_id = flow.id.to_string();

    storage.save_flow(&flow).unwrap();
    let retrieved = storage.get_flow(&flow_id).unwrap().unwrap();

    assert_eq!(retrieved.id, flow.id);
    assert_eq!(retrieved.request.method, HttpMethod::Get);
    assert_eq!(retrieved.response.as_ref().unwrap().status_code, 200);
    assert_eq!(
        String::from_utf8_lossy(&retrieved.response.unwrap().body.unwrap()),
        "body-alpha"
    );
}

#[test]
fn storage_list_flows_returns_correct_count() {
    let temp_dir = TempDir::new().unwrap();
    let storage = ProjectStorage::open(temp_dir.path()).unwrap();

    for i in 0..10 {
        storage.save_flow(&make_flow(&format!("item-{i}"))).unwrap();
    }

    let flows = storage.list_flows(100).unwrap();
    assert_eq!(flows.len(), 10);
}

#[test]
fn storage_list_flows_limit() {
    let temp_dir = TempDir::new().unwrap();
    let storage = ProjectStorage::open(temp_dir.path()).unwrap();

    for i in 0..20 {
        storage.save_flow(&make_flow(&format!("item-{i}"))).unwrap();
    }

    let flows = storage.list_flows(5).unwrap();
    assert_eq!(flows.len(), 5);
}

#[test]
fn storage_overwrite_flow() {
    let temp_dir = TempDir::new().unwrap();
    let storage = ProjectStorage::open(temp_dir.path()).unwrap();

    let mut flow = make_flow("original");
    let flow_id = flow.id.to_string();
    storage.save_flow(&flow).unwrap();

    // Modify and overwrite
    flow.request.url = url::Url::parse("http://modified.example.com/").unwrap();
    storage.save_flow(&flow).unwrap();

    let retrieved = storage.get_flow(&flow_id).unwrap().unwrap();
    assert_eq!(
        retrieved.request.url.as_str(),
        "http://modified.example.com/"
    );
}

#[test]
fn storage_get_nonexistent_flow_returns_none() {
    let temp_dir = TempDir::new().unwrap();
    let storage = ProjectStorage::open(temp_dir.path()).unwrap();

    let result = storage.get_flow("nonexistent-id").unwrap();
    assert!(result.is_none());
}

#[test]
fn storage_flow_not_found() {
    let temp_dir = TempDir::new().unwrap();
    let storage = ProjectStorage::open(temp_dir.path()).unwrap();

    let flows = storage.list_flows(10).unwrap();
    assert!(flows.is_empty());
}
