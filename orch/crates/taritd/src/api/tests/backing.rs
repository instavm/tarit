//! Per-incarnation disk files: the statements each volume request sends, and
//! the regressions for a disk that must start from its own file only.

use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// What a request sent: SQL statements per store, and how often it took a
/// PostgreSQL connection from the pool (a reused connection is checked with
/// an empty query first; a new one is a new connection).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Sent {
    postgres: Vec<String>,
    acquisitions: usize,
    sqlite: Vec<String>,
}

#[derive(Default)]
struct PgCounts {
    statements: Vec<String>,
    acquisitions: usize,
}

/// A pass-through between the fleet's pool and PostgreSQL that records each
/// statement the client sends: every Bind (an extended-protocol execution,
/// named by the Parse that prepared it) and every non-empty simple Query
/// (BEGIN, COMMIT). The pool's empty recycle query counts as an acquisition.
async fn pg_counting_proxy(upstream: String) -> (u16, Arc<Mutex<PgCounts>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let counts = Arc::new(Mutex::new(PgCounts::default()));
    let shared = Arc::clone(&counts);
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let (counts, upstream) = (Arc::clone(&shared), upstream.clone());
            tokio::spawn(async move {
                let server = tokio::net::TcpStream::connect(&upstream).await.unwrap();
                counts.lock().unwrap().acquisitions += 1;
                let (mut from_client, mut to_client) = client.into_split();
                let (mut from_server, mut to_server) = server.into_split();
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut from_server, &mut to_client).await;
                });
                // The startup message has no type byte.
                let mut length = [0u8; 4];
                if from_client.read_exact(&mut length).await.is_err() {
                    return;
                }
                let mut body = vec![0; u32::from_be_bytes(length) as usize - 4];
                if from_client.read_exact(&mut body).await.is_err() {
                    return;
                }
                to_server.write_all(&length).await.unwrap();
                to_server.write_all(&body).await.unwrap();
                let mut prepared = HashMap::<String, String>::new();
                loop {
                    let mut head = [0u8; 5];
                    if from_client.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    let length = u32::from_be_bytes(head[1..].try_into().unwrap()) as usize;
                    let mut body = vec![0; length - 4];
                    if from_client.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let mut strings = body
                        .split(|byte| *byte == 0)
                        .map(|part| String::from_utf8_lossy(part).into_owned());
                    match head[0] {
                        b'P' => {
                            let name = strings.next().unwrap_or_default();
                            prepared.insert(name, strings.next().unwrap_or_default());
                        }
                        b'B' => {
                            let _portal = strings.next();
                            let name = strings.next().unwrap_or_default();
                            let sql = prepared.get(&name).cloned().unwrap_or(name);
                            counts.lock().unwrap().statements.push(sql);
                        }
                        b'Q' => {
                            let sql = strings.next().unwrap_or_default();
                            let mut counts = counts.lock().unwrap();
                            if sql.trim().is_empty() {
                                counts.acquisitions += 1;
                            } else {
                                counts.statements.push(sql);
                            }
                        }
                        _ => {}
                    }
                    if to_server.write_all(&head).await.is_err()
                        || to_server.write_all(&body).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    (port, counts)
}

type CountedState = (
    AppState,
    Arc<Mutex<Vec<String>>>,
    Option<Arc<Mutex<PgCounts>>>,
);

/// A node whose SQLite statements are recorded, with a PostgreSQL fleet
/// behind a counting proxy when `fleet` is set. `None` only when no test
/// database is configured and none is required.
fn counted_state(runtime: &tokio::runtime::Runtime, fleet: bool) -> Option<CountedState> {
    let mut state = test_state();
    let sqlite = Arc::new(Mutex::new(Vec::new()));
    state
        .store
        .lock()
        .unwrap()
        .trace_statements(Some(Arc::clone(&sqlite)))
        .unwrap();
    if !fleet {
        return Some((state, sqlite, None));
    }
    let url = std::env::var("TARIT_TEST_DATABASE_URL")
        .ok()
        .filter(|url| !url.is_empty());
    assert!(
        url.is_some() || std::env::var("TARIT_REQUIRE_TEST_DATABASE").as_deref() != Ok("1"),
        "TARIT_TEST_DATABASE_URL is required for PostgreSQL regressions"
    );
    let url = url?;
    let config: tokio_postgres::Config = url.parse().unwrap();
    let host = match &config.get_hosts()[0] {
        tokio_postgres::config::Host::Tcp(host) => host.clone(),
        #[cfg(unix)]
        other => panic!("the statement count needs a TCP database address, not {other:?}"),
    };
    let port = config.get_ports().first().copied().unwrap_or(5432);
    let (proxy, counts) = runtime.block_on(pg_counting_proxy(format!("{host}:{port}")));
    let proxied = if url.contains(&format!("@{host}:{port}")) {
        url.replacen(
            &format!("@{host}:{port}"),
            &format!("@127.0.0.1:{proxy}"),
            1,
        )
    } else {
        url.replacen(&format!("@{host}"), &format!("@127.0.0.1:{proxy}"), 1)
    };
    assert_ne!(
        proxied, url,
        "the database URL was not pointed at the proxy"
    );
    state.fleet = Some(Arc::new(
        runtime
            .block_on(tarit_fleet::PostgresFleet::connect(&proxied))
            .unwrap(),
    ));
    Some((state, sqlite, Some(counts)))
}

/// What `step` sent, with nothing else counted.
fn sent<T>(
    sqlite: &Mutex<Vec<String>>,
    postgres: Option<&Arc<Mutex<PgCounts>>>,
    step: impl FnOnce() -> T,
) -> (T, Sent) {
    sqlite.lock().unwrap().clear();
    if let Some(postgres) = postgres {
        *postgres.lock().unwrap() = PgCounts::default();
    }
    let value = step();
    // Audit records are written the same way for every request.
    let mut sent = Sent {
        sqlite: std::mem::take(&mut *sqlite.lock().unwrap())
            .into_iter()
            .filter(|sql| !sql.contains("audit_outbox"))
            .collect(),
        ..Sent::default()
    };
    if let Some(postgres) = postgres {
        let counts = std::mem::take(&mut *postgres.lock().unwrap());
        sent.postgres = counts.statements;
        sent.acquisitions = counts.acquisitions;
    }
    (value, sent)
}

/// One pass over every volume request the budget covers, in order; returns
/// what each sent. The second pass is the one compared: the first warms
/// what a process does once (type lookups, new pool connections).
fn volume_request_costs(
    state: &AppState,
    runtime: &tokio::runtime::Runtime,
    sqlite: &Mutex<Vec<String>>,
    postgres: Option<&Arc<Mutex<PgCounts>>>,
    leftovers: &mut Vec<VmRecord>,
) -> Vec<(&'static str, Sent)> {
    let size = 4 * 1024 * 1024;
    let app = router(state.clone());
    let post = |body: serde_json::Value| {
        let app = app.clone();
        move || {
            let response = runtime.block_on(request_json(
                app,
                "POST",
                "/v1/volumes",
                "tenant-a-key",
                body,
            ));
            let status = response.status();
            let body = runtime
                .block_on(to_bytes(response.into_body(), usize::MAX))
                .unwrap();
            (status, String::from_utf8_lossy(&body).into_owned())
        }
    };
    let blank = |id: Uuid| serde_json::json!({"id": id, "name": format!("budget-{}", id.simple()), "size_bytes": size});
    let mut costs = Vec::new();
    let expect = |label: &'static str, step: (StatusCode, String), want: StatusCode| {
        assert_eq!(step.0, want, "{label}: {}", step.1);
    };

    let id = Uuid::new_v4();
    let (answer, cost) = sent(sqlite, postgres, post(blank(id)));
    expect("create blank", answer, StatusCode::CREATED);
    costs.push(("create blank", cost));

    let image = Uuid::new_v4();
    let (answer, cost) = sent(
        sqlite,
        postgres,
        post(
            serde_json::json!({"id": image, "name": format!("budget-{}", image.simple()), "source_image": "@default"}),
        ),
    );
    expect("create from image", answer, StatusCode::CREATED);
    costs.push(("create from image", cost));

    let copy = Uuid::new_v4();
    let (answer, cost) = sent(
        sqlite,
        postgres,
        post(
            serde_json::json!({"id": copy, "name": format!("budget-{}", copy.simple()), "source_volume_id": id}),
        ),
    );
    expect("copy, new destination", answer, StatusCode::CREATED);
    costs.push(("copy, new destination", cost));

    // A VM on this node holding `id` read-write. A disk checkpoint needs the
    // VM running under a VMM, which these tests do not start.
    let vm_id = Uuid::new_v4();
    insert_vm(state, vm_id, "tenant-a", VmStatus::Paused);
    let vm = state.store.lock().unwrap().get_vm(vm_id).unwrap();
    if let Some(fleet) = &state.fleet {
        runtime.block_on(fleet.upsert_vm(&vm)).unwrap();
        leftovers.push(vm.clone());
    }
    let mut request: CreateVmRequest = serde_json::from_value(
        serde_json::json!({"volumes": [{"volume_id": id, "mode": "read_write"}]}),
    )
    .unwrap();
    request.owner_key = Some("tenant-a".into());
    let identity = state.config.api_keys.resolve("tenant-a-key").unwrap();
    let ((), cost) = sent(sqlite, postgres, || {
        runtime.block_on(async {
            requested_volume_host(state, &identity, &request)
                .await
                .unwrap();
            ops::bind_requested_vm_volumes(state, &request, vm_id)
                .await
                .unwrap();
        })
    });
    costs.push(("attach one writable disk", cost));

    let ((), cost) = sent(sqlite, postgres, || {
        if let Some(fleet) = &state.fleet {
            runtime
                .block_on(fleet.unbind_vm_volumes("tenant-a", vm_id))
                .unwrap();
        }
        state
            .store
            .lock()
            .unwrap()
            .unbind_vm_volumes("tenant-a", vm_id)
            .unwrap();
    });
    costs.push(("detach", cost));

    let target = runtime
        .block_on(read_volume(state, "tenant-a", copy))
        .unwrap();
    let rollback =
        serde_json::json!({"source_volume_id": id, "expected_revision": target.revision});
    let (answer, cost) = sent(sqlite, postgres, || {
        let response = runtime.block_on(request_json(
            app.clone(),
            "POST",
            &format!("/v1/volumes/{copy}/rollback"),
            "tenant-a-key",
            rollback,
        ));
        let status = response.status();
        let body = runtime
            .block_on(to_bytes(response.into_body(), usize::MAX))
            .unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    });
    expect("rollback", answer, StatusCode::OK);
    costs.push(("rollback", cost));

    let (answer, cost) = sent(sqlite, postgres, post(blank(id)));
    expect("replay, full path (blank)", answer, StatusCode::OK);
    costs.push(("replay, full path (blank)", cost));

    let (answer, cost) = sent(sqlite, postgres, || {
        let response = runtime.block_on(request_json(
            app.clone(),
            "DELETE",
            &format!("/v1/volumes/{image}"),
            "tenant-a-key",
            serde_json::json!({}),
        ));
        (response.status(), String::new())
    });
    expect("delete", answer, StatusCode::NO_CONTENT);
    costs.push(("delete", cost));
    costs
}

/// The boot image `@default` names, 4 MiB, written once.
fn default_boot_image(state: &AppState) {
    use std::os::unix::fs::OpenOptionsExt;
    let size = 4 * 1024 * 1024;
    let rootfs = &state.config.rootfs;
    if std::fs::metadata(rootfs).is_ok_and(|meta| meta.len() == size) {
        return;
    }
    std::fs::create_dir_all(rootfs.parent().unwrap()).unwrap();
    let image = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(rootfs)
        .unwrap();
    image.set_len(size).unwrap();
    image.sync_all().unwrap();
}

/// SQLite statements per request on a single node, audit records aside. The
/// first numbers recorded here are the base's; a change may lower a number
/// and must not raise one.
const SINGLE_NODE_BUDGET: &[(&str, usize)] = &[
    ("create blank", 4),
    ("create from image", 4),
    ("copy, new destination", 15),
    ("attach one writable disk", 8),
    ("detach", 1),
    ("rollback", 21),
    ("replay, full path (blank)", 3),
    // The base sent 10: a delete now removes the row it claimed without
    // reading it again.
    ("delete", 9),
];

/// `(request, PostgreSQL statements, pool acquisitions, SQLite statements)`
/// on a fleet worker; the same rule.
const FLEET_BUDGET: &[(&str, usize, usize, usize)] = &[
    ("create blank", 3, 3, 4),
    ("create from image", 3, 3, 4),
    ("copy, new destination", 12, 12, 10),
    ("attach one writable disk", 10, 3, 9),
    ("detach", 1, 1, 1),
    ("rollback", 19, 19, 12),
    ("replay, full path (blank)", 3, 2, 3),
    // The base sent (9, 5, 9); see the single-node delete.
    ("delete", 9, 5, 8),
];

fn print_costs(label: &str, costs: &[(&'static str, Sent)]) {
    for (request, sent) in costs {
        println!(
            "\n{label} {request}: postgres={} acquisitions={} sqlite={}",
            sent.postgres.len(),
            sent.acquisitions,
            sent.sqlite.len()
        );
        for sql in &sent.postgres {
            println!(
                "    pg: {}",
                sql.split_whitespace().collect::<Vec<_>>().join(" ")
            );
        }
        for sql in &sent.sqlite {
            println!(
                "    sqlite: {}",
                sql.split_whitespace().collect::<Vec<_>>().join(" ")
            );
        }
    }
}

#[test]
fn volume_requests_send_no_more_statements_than_the_budget() {
    let runtime = test_runtime();
    let (state, sqlite, _) = counted_state(&runtime, false).unwrap();
    default_boot_image(&state);
    let mut leftovers = Vec::new();
    volume_request_costs(&state, &runtime, &sqlite, None, &mut leftovers);
    let costs = volume_request_costs(&state, &runtime, &sqlite, None, &mut leftovers);
    print_costs("single node", &costs);
    let measured: Vec<_> = costs
        .iter()
        .map(|(request, sent)| (*request, sent.sqlite.len()))
        .collect();
    assert_eq!(measured, SINGLE_NODE_BUDGET);
}

#[test]
fn fleet_volume_requests_send_no_more_statements_than_the_budget() {
    let runtime = test_runtime();
    let _guard = API_POSTGRES_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some((state, sqlite, postgres)) = counted_state(&runtime, true) else {
        return;
    };
    default_boot_image(&state);
    let mut leftovers = FleetLeftovers {
        url: std::env::var("TARIT_TEST_DATABASE_URL").unwrap(),
        vms: Vec::new(),
        hosts: Vec::new(),
    };
    let postgres = postgres.as_ref();
    volume_request_costs(&state, &runtime, &sqlite, postgres, &mut leftovers.vms);
    let costs = volume_request_costs(&state, &runtime, &sqlite, postgres, &mut leftovers.vms);
    print_costs("fleet", &costs);
    let measured: Vec<_> = costs
        .iter()
        .map(|(request, sent)| {
            (
                *request,
                sent.postgres.len(),
                sent.acquisitions,
                sent.sqlite.len(),
            )
        })
        .collect();
    assert_eq!(measured, FLEET_BUDGET);
}

/// The file a disk row's storage is in.
fn disk_file(state: &AppState, row: &VolumeRecord) -> PathBuf {
    state
        .config
        .images_dir
        .join("volumes")
        .join(crate::volume_provider::backing_name(row).file_name())
}

/// `row` as a later disk with the same id is recorded: its own incarnation.
fn incarnation(row: VolumeRecord) -> VolumeRecord {
    VolumeRecord {
        backing_key: Some(Uuid::new_v4()),
        ..row
    }
}

/// Record `row` in the authoritative store and, on a fleet worker, the
/// node's copy, as a request that inserted it would.
fn record_row(state: &AppState, runtime: &tokio::runtime::Runtime, row: &VolumeRecord) {
    if let Some(fleet) = &state.fleet {
        assert_eq!(&runtime.block_on(fleet.insert_volume(row)).unwrap(), row);
    }
    assert_eq!(
        &state.store.lock().unwrap().insert_volume(row).unwrap(),
        row
    );
}

/// End the disk `id` in every store, as requests that finished elsewhere
/// would: an unfinished disk is marked failed, then it is deleted.
fn remove_rows(state: &AppState, runtime: &tokio::runtime::Runtime, id: Uuid) {
    let finish = |row: &VolumeRecord| VolumeTransition {
        expected_status: row.status,
        expected_revision: row.revision,
        status: VolumeStatus::Error,
        last_error: Some("ended by the test"),
        updated_at: Timestamp::now(),
        expected_backing_key: row.backing_key,
    };
    if let Some(fleet) = &state.fleet {
        let mut row = runtime.block_on(fleet.get_volume("tenant-a", id)).unwrap();
        if row.status != VolumeStatus::Available && row.status != VolumeStatus::Error {
            row = runtime
                .block_on(fleet.transition_volume("tenant-a", id, finish(&row)))
                .unwrap();
        }
        let deleting = runtime
            .block_on(fleet.begin_volume_delete(
                "tenant-a",
                id,
                row.status,
                row.revision,
                row.backing_key,
                Timestamp::now(),
            ))
            .unwrap();
        runtime
            .block_on(fleet.delete_volume_metadata(
                "tenant-a",
                id,
                deleting.revision,
                deleting.backing_key,
            ))
            .unwrap();
    }
    let store = state.store.lock().unwrap();
    let mut row = store.get_volume("tenant-a", id).unwrap();
    if row.status != VolumeStatus::Available && row.status != VolumeStatus::Error {
        row = store
            .transition_volume("tenant-a", id, finish(&row))
            .unwrap();
    }
    let deleting = store
        .begin_volume_delete(
            "tenant-a",
            id,
            row.status,
            row.revision,
            row.backing_key,
            Timestamp::now(),
        )
        .unwrap();
    store
        .delete_volume_metadata("tenant-a", id, deleting.revision, deleting.backing_key)
        .unwrap();
}

/// Send a request in the background; the answer once it ends.
fn spawn_request(
    state: &AppState,
    runtime: &tokio::runtime::Runtime,
    method: &'static str,
    uri: String,
    body: serde_json::Value,
) -> tokio::task::JoinHandle<(StatusCode, String)> {
    let app = router(state.clone());
    runtime.spawn(async move {
        let response = request_json(app, method, &uri, "tenant-a-key", body).await;
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    })
}

fn new_disk(state: &AppState, runtime: &tokio::runtime::Runtime, key: &str, marker: &[u8]) -> Uuid {
    let id = Uuid::new_v4();
    let (status, body) = post_volume(
        state,
        runtime,
        key,
        serde_json::json!({"id": id, "name": format!("disk-{}", id.simple()), "size_bytes": 4 * 1024 * 1024}),
    );
    assert_eq!(status, StatusCode::CREATED, "{body}");
    mark_backing(state, id, marker);
    id
}

/// The authoritative row of `id`, if any.
fn row_of(state: &AppState, runtime: &tokio::runtime::Runtime, id: Uuid) -> Option<VolumeRecord> {
    runtime.block_on(read_volume(state, "tenant-a", id)).ok()
}

/// Each kind of create starts its disk from its own contents and leaves any
/// other file alone.
fn creates_start_from_their_own_contents(state: AppState, runtime: &tokio::runtime::Runtime) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let size: u64 = 4 * 1024 * 1024;
    let planted = b"bytes already in the file at this name";
    let plant = |id: Uuid| {
        let path = volume_backing(&state, id);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.set_len(size).unwrap();
        file.write_all(planted).unwrap();
        file.sync_all().unwrap();
        path
    };
    default_boot_image(&state);
    let source = new_disk(
        &state,
        runtime,
        "tenant-b-key",
        b"tenant-b's own source bytes",
    );
    let cases: [(serde_json::Value, &[u8]); 3] = [
        (serde_json::json!({ "size_bytes": size }), &[0; 38]),
        (serde_json::json!({"source_image": "@default"}), &[0; 38]),
        (
            serde_json::json!({ "source_volume_id": source }),
            b"tenant-b's own source bytes",
        ),
    ];
    for (shape, expected) in cases {
        let id = Uuid::new_v4();
        let path = plant(id);
        let mut body = serde_json::json!({"id": id, "name": format!("new-{}", id.simple())});
        body.as_object_mut()
            .unwrap()
            .extend(shape.as_object().unwrap().clone());
        let (status, answer) = post_volume(&state, runtime, "tenant-b-key", body.clone());
        assert_eq!(status, StatusCode::CREATED, "{body} {answer}");
        let row = runtime
            .block_on(read_volume(&state, "tenant-b", id))
            .unwrap();
        let file = disk_file(&state, &row);
        assert_ne!(file, path, "{body}: the disk uses the file already there");
        assert!(
            std::fs::read(&file).unwrap().starts_with(expected),
            "{body}: the disk does not start from its own contents"
        );
        assert!(std::fs::read(&path).unwrap().starts_with(planted));
    }
}

#[test]
fn creates_start_from_their_own_contents_on_both_stores() {
    on_both_stores(creates_start_from_their_own_contents);
}

/// A copy delayed before it takes its source changes only the disk it
/// recorded, in both cases of the stale-copy check (the disk ended; the disk
/// ended and recorded again).
fn delayed_copy_before_its_source(
    state: AppState,
    runtime: &tokio::runtime::Runtime,
    recorded_again: bool,
) {
    let host = state.config.host_id.clone();
    let a = new_disk(
        &state,
        runtime,
        "tenant-a-key",
        b"contents of tenant-a's disk A",
    );
    let template = seed_volume(&state, runtime, Uuid::new_v4(), false, Some(&host), None);
    let id = Uuid::new_v4();
    let disk = incarnation(VolumeRecord {
        id,
        name: format!("copy-{}", id.simple()),
        status: VolumeStatus::Creating,
        revision: 1,
        init_fingerprint: Some(format!("v1;kind=volume;source={a};vm=;snapshot=0")),
        ..template
    });
    record_row(&state, runtime, &disk);
    let copy = serde_json::json!({"id": id, "name": disk.name, "source_volume_id": a});
    let pause = ops::pause_lifecycle(&state, LifecyclePause::VolumeCopy);
    let delayed = spawn_request(&state, runtime, "POST", "/v1/volumes".into(), copy.clone());
    runtime.block_on(pause.entered.notified());
    state
        .lifecycle_pauses
        .lock()
        .unwrap()
        .remove(&LifecyclePause::VolumeCopy);
    let (status, body) = post_volume(&state, runtime, "tenant-a-key", copy);
    assert!(
        [StatusCode::OK, StatusCode::CREATED].contains(&status),
        "{body}"
    );
    let finished = row_of(&state, runtime, id).unwrap();
    let deleted = runtime.block_on(request_json(
        router(state.clone()),
        "DELETE",
        &format!("/v1/volumes/{id}"),
        "tenant-a-key",
        serde_json::json!({}),
    ));
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    assert!(!disk_file(&state, &finished).exists());
    if recorded_again {
        let other = new_disk(
            &state,
            runtime,
            "tenant-a-key",
            b"contents of tenant-a's disk C",
        );
        let now = Timestamp::now().to_microsecond_precision();
        let again = incarnation(VolumeRecord {
            init_fingerprint: Some(format!("v1;kind=volume;source={other};vm=;snapshot=0")),
            created_at: now,
            updated_at: now,
            ..disk.clone()
        });
        record_row(&state, runtime, &again);
        pause.release.notify_one();
        let stale = runtime.block_on(delayed).unwrap();
        assert!(
            [StatusCode::NOT_FOUND, StatusCode::CONFLICT].contains(&stale.0),
            "{stale:?}"
        );
        assert_eq!(row_of(&state, runtime, id).unwrap(), again);
        assert!(!disk_file(&state, &again).exists());
        return;
    }
    pause.release.notify_one();
    let stale = runtime.block_on(delayed).unwrap();
    assert!(
        [StatusCode::NOT_FOUND, StatusCode::CONFLICT].contains(&stale.0),
        "{stale:?}"
    );
    // A disk created next with this id holds its own source's bytes.
    let b = new_disk(
        &state,
        runtime,
        "tenant-b-key",
        b"contents of tenant-b's disk B",
    );
    let (status, body) = post_volume(
        &state,
        runtime,
        "tenant-b-key",
        serde_json::json!({"id": id, "name": format!("reused-{}", id.simple()), "source_volume_id": b}),
    );
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let theirs = runtime
        .block_on(read_volume(&state, "tenant-b", id))
        .unwrap();
    assert!(std::fs::read(disk_file(&state, &theirs))
        .unwrap()
        .starts_with(b"contents of tenant-b's disk B"));
}

#[test]
fn a_delayed_copy_leaves_nothing_a_later_disk_starts_from() {
    on_both_stores(|state, runtime| delayed_copy_before_its_source(state, runtime, false));
}

#[test]
fn a_delayed_copy_leaves_a_disk_recorded_again_alone() {
    on_both_stores(|state, runtime| delayed_copy_before_its_source(state, runtime, true));
}

/// A copy past its last check changes only the disk it recorded, even
/// against a disk recorded again with the same source, status, revision and
/// timestamps; that disk's own request then finishes it.
fn copy_past_its_check_into_a_replaced_disk(state: AppState, runtime: &tokio::runtime::Runtime) {
    let host = state.config.host_id.clone();
    let a = new_disk(
        &state,
        runtime,
        "tenant-a-key",
        b"contents of tenant-a's disk A",
    );
    let template = seed_volume(&state, runtime, Uuid::new_v4(), false, Some(&host), None);
    let id = Uuid::new_v4();
    let disk = incarnation(VolumeRecord {
        id,
        name: format!("copy-{}", id.simple()),
        status: VolumeStatus::Creating,
        revision: 1,
        init_fingerprint: Some(format!("v1;kind=volume;source={a};vm=;snapshot=0")),
        ..template
    });
    record_row(&state, runtime, &disk);
    let copy = serde_json::json!({"id": id, "name": disk.name, "source_volume_id": a});
    let pause = ops::pause_lifecycle(&state, LifecyclePause::VolumeInit);
    let delayed = spawn_request(&state, runtime, "POST", "/v1/volumes".into(), copy.clone());
    runtime.block_on(pause.entered.notified());
    state
        .lifecycle_pauses
        .lock()
        .unwrap()
        .remove(&LifecyclePause::VolumeInit);
    remove_rows(&state, runtime, id);
    let again = incarnation(disk.clone());
    record_row(&state, runtime, &again);
    pause.release.notify_one();
    let stale = runtime.block_on(delayed).unwrap();
    assert!(
        [StatusCode::NOT_FOUND, StatusCode::CONFLICT].contains(&stale.0),
        "{stale:?}"
    );
    assert_eq!(row_of(&state, runtime, id).unwrap(), again);
    assert!(!disk_file(&state, &again).exists());
    // The new disk's own request finishes it from its source.
    let (status, body) = post_volume(&state, runtime, "tenant-a-key", copy);
    assert!(
        [StatusCode::OK, StatusCode::CREATED].contains(&status),
        "{body}"
    );
    let finished = row_of(&state, runtime, id).unwrap();
    assert_eq!(finished.status, VolumeStatus::Available);
    assert!(std::fs::read(disk_file(&state, &finished))
        .unwrap()
        .starts_with(b"contents of tenant-a's disk A"));
}

#[test]
fn a_copy_past_its_check_leaves_a_replaced_disk_alone() {
    on_both_stores(copy_past_its_check_into_a_replaced_disk);
}

/// A blank create changes only the disk it recorded, whether its write
/// succeeds or fails.
fn delayed_blank_into_a_replaced_disk(
    state: AppState,
    runtime: &tokio::runtime::Runtime,
    fails: bool,
) {
    let id = Uuid::new_v4();
    let body = serde_json::json!({"id": id, "name": format!("blank-{}", id.simple()), "size_bytes": 4 * 1024 * 1024});
    let pause = ops::pause_lifecycle(&state, LifecyclePause::VolumeInit);
    let delayed = spawn_request(&state, runtime, "POST", "/v1/volumes".into(), body);
    runtime.block_on(pause.entered.notified());
    state
        .lifecycle_pauses
        .lock()
        .unwrap()
        .remove(&LifecyclePause::VolumeInit);
    let disk = row_of(&state, runtime, id).unwrap();
    assert_eq!(disk.status, VolumeStatus::Creating);
    if fails {
        // The write fails.
        std::fs::create_dir(disk_file(&state, &disk)).unwrap();
    }
    remove_rows(&state, runtime, id);
    let again = incarnation(disk.clone());
    record_row(&state, runtime, &again);
    pause.release.notify_one();
    let stale = runtime.block_on(delayed).unwrap();
    assert_ne!(stale.0, StatusCode::CREATED, "{stale:?}");
    assert_ne!(stale.0, StatusCode::OK, "{stale:?}");
    assert_eq!(row_of(&state, runtime, id).unwrap(), again);
    if fails {
        let _ = std::fs::remove_dir(disk_file(&state, &disk));
    }
}

#[test]
fn a_delayed_blank_create_leaves_a_replaced_disk_alone() {
    on_both_stores(|state, runtime| delayed_blank_into_a_replaced_disk(state, runtime, false));
}

#[test]
fn a_delayed_blank_failure_leaves_a_replaced_disk_alone() {
    on_both_stores(|state, runtime| delayed_blank_into_a_replaced_disk(state, runtime, true));
}

/// A copy that saw its disk records no new one, so it never leaves a disk
/// `creating` that DELETE refuses.
fn copy_whose_disk_vanished_before_recording(state: AppState, runtime: &tokio::runtime::Runtime) {
    let source = new_disk(&state, runtime, "tenant-a-key", b"the source");
    let id = Uuid::new_v4();
    let copy = serde_json::json!({"id": id, "name": format!("copy-{}", id.simple()), "source_volume_id": source});
    let (status, body) = post_volume(&state, runtime, "tenant-a-key", copy.clone());
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let pause = ops::pause_lifecycle(&state, LifecyclePause::VolumeRecord);
    let delayed = spawn_request(&state, runtime, "POST", "/v1/volumes".into(), copy);
    runtime.block_on(pause.entered.notified());
    state
        .lifecycle_pauses
        .lock()
        .unwrap()
        .remove(&LifecyclePause::VolumeRecord);
    let deleted = runtime.block_on(request_json(
        router(state.clone()),
        "DELETE",
        &format!("/v1/volumes/{id}"),
        "tenant-a-key",
        serde_json::json!({}),
    ));
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    // Another copy holds the source.
    let hold = |from: VolumeStatus, to: VolumeStatus| {
        let transition = |row: &VolumeRecord| VolumeTransition {
            expected_status: from,
            expected_revision: row.revision,
            status: to,
            last_error: None,
            updated_at: Timestamp::now(),
            expected_backing_key: row.backing_key,
        };
        if let Some(fleet) = &state.fleet {
            let row = runtime
                .block_on(fleet.get_volume("tenant-a", source))
                .unwrap();
            runtime
                .block_on(fleet.transition_volume("tenant-a", source, transition(&row)))
                .unwrap();
        }
        let store = state.store.lock().unwrap();
        let row = store.get_volume("tenant-a", source).unwrap();
        store
            .transition_volume("tenant-a", source, transition(&row))
            .unwrap();
    };
    hold(VolumeStatus::Available, VolumeStatus::Copying);
    pause.release.notify_one();
    let answer = runtime.block_on(delayed).unwrap();
    assert_eq!(answer.0, StatusCode::CONFLICT, "{}", answer.1);
    hold(VolumeStatus::Copying, VolumeStatus::Available);
    if let Some(left) = row_of(&state, runtime, id) {
        let status = runtime
            .block_on(request_json(
                router(state.clone()),
                "DELETE",
                &format!("/v1/volumes/{id}"),
                "tenant-a-key",
                serde_json::json!({}),
            ))
            .status();
        assert_eq!(status, StatusCode::NO_CONTENT, "left behind: {left:?}");
    }
}

#[test]
fn a_copy_whose_disk_vanished_leaves_no_stranded_disk() {
    on_both_stores(copy_whose_disk_vanished_before_recording);
}

/// A delete removes only the records of the disk it claimed.
fn delete_finishing_after_its_disk_was_replaced(
    state: AppState,
    runtime: &tokio::runtime::Runtime,
) {
    let id = Uuid::new_v4();
    let blank = serde_json::json!({"id": id, "name": format!("disk-{}", id.simple()), "size_bytes": 4 * 1024 * 1024});
    let (status, body) = post_volume(&state, runtime, "tenant-a-key", blank.clone());
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let pause = ops::pause_lifecycle(&state, LifecyclePause::VolumeDelete);
    let delayed = spawn_request(
        &state,
        runtime,
        "DELETE",
        format!("/v1/volumes/{id}"),
        serde_json::json!({}),
    );
    runtime.block_on(pause.entered.notified());
    state
        .lifecycle_pauses
        .lock()
        .unwrap()
        .remove(&LifecyclePause::VolumeDelete);
    // Another delete of the same disk removes its records.
    if let Some(fleet) = &state.fleet {
        let row = runtime.block_on(fleet.get_volume("tenant-a", id)).unwrap();
        runtime
            .block_on(fleet.delete_volume_metadata("tenant-a", id, row.revision, row.backing_key))
            .unwrap();
    }
    {
        let store = state.store.lock().unwrap();
        let row = store.get_volume("tenant-a", id).unwrap();
        store
            .delete_volume_metadata("tenant-a", id, row.revision, row.backing_key)
            .unwrap();
    }
    let (status, body) = post_volume(&state, runtime, "tenant-a-key", blank);
    assert_eq!(status, StatusCode::CREATED, "{body}");
    // The new disk's own delete has claimed it.
    if let Some(fleet) = &state.fleet {
        let row = runtime.block_on(fleet.get_volume("tenant-a", id)).unwrap();
        runtime
            .block_on(fleet.begin_volume_delete(
                "tenant-a",
                id,
                row.status,
                row.revision,
                row.backing_key,
                Timestamp::now(),
            ))
            .unwrap();
    }
    let claimed = {
        let store = state.store.lock().unwrap();
        let row = store.get_volume("tenant-a", id).unwrap();
        store
            .begin_volume_delete(
                "tenant-a",
                id,
                row.status,
                row.revision,
                row.backing_key,
                Timestamp::now(),
            )
            .unwrap()
    };
    pause.release.notify_one();
    let first = runtime.block_on(delayed).unwrap();
    let local = state.store.lock().unwrap().get_volume("tenant-a", id);
    assert_eq!(local.as_ref().ok(), Some(&claimed), "{first:?}");
    let left = row_of(&state, runtime, id);
    assert_eq!(
        left.as_ref().map(|row| row.status),
        Some(VolumeStatus::Deleting),
        "{first:?}"
    );
    // The new disk's delete completes.
    let status = runtime
        .block_on(request_json(
            router(state.clone()),
            "DELETE",
            &format!("/v1/volumes/{id}"),
            "tenant-a-key",
            serde_json::json!({}),
        ))
        .status();
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[test]
fn a_delete_leaves_a_replaced_disk_to_its_own_delete() {
    on_both_stores(delete_finishing_after_its_disk_was_replaced);
}

/// A disk as v0.2.0 recorded it, with its file at the legacy name.
fn legacy_disk(state: &AppState, runtime: &tokio::runtime::Runtime, marker: &[u8]) -> VolumeRecord {
    let host = state.config.host_id.clone();
    let row = seed_volume(state, runtime, Uuid::new_v4(), false, Some(&host), None);
    assert!(volume_backing(state, row.id).exists());
    mark_backing(state, row.id, marker);
    row
}

/// A disk recorded before this release keeps working: replay, attach, copy
/// from, roll back either way and delete, all on its legacy file.
fn legacy_disks_keep_working(state: AppState, runtime: &tokio::runtime::Runtime) {
    let app = router(state.clone());
    let send = |method: &str, uri: String, body: serde_json::Value| {
        let response = runtime.block_on(request_json(
            app.clone(),
            method,
            &uri,
            "tenant-a-key",
            body,
        ));
        let status = response.status();
        let body = runtime
            .block_on(to_bytes(response.into_body(), usize::MAX))
            .unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    };
    let disk = legacy_disk(&state, runtime, b"written under v0.2.0");
    // A replay of the create that made it.
    let replay =
        serde_json::json!({"id": disk.id, "name": disk.name, "size_bytes": disk.size_bytes});
    let (status, body) = send("POST", "/v1/volumes".into(), replay.clone());
    assert_eq!(status, StatusCode::OK, "{body}");
    // Attach: the VM is given the legacy file.
    let vm_id = Uuid::new_v4();
    insert_vm(&state, vm_id, "tenant-a", VmStatus::Running);
    let vm = state.store.lock().unwrap().get_vm(vm_id).unwrap();
    let _leftovers = state.fleet.as_ref().map(|fleet| {
        runtime.block_on(fleet.upsert_vm(&vm)).unwrap();
        FleetLeftovers {
            url: std::env::var("TARIT_TEST_DATABASE_URL").unwrap(),
            vms: vec![vm.clone()],
            hosts: Vec::new(),
        }
    });
    let mut request: CreateVmRequest = serde_json::from_value(
        serde_json::json!({"volumes": [{"volume_id": disk.id, "mode": "read_write"}]}),
    )
    .unwrap();
    request.owner_key = Some("tenant-a".into());
    let spawn = runtime
        .block_on(ops::bind_requested_vm_volumes(&state, &request, vm_id))
        .unwrap();
    assert_eq!(spawn.len(), 1);
    assert_eq!(spawn[0].id, disk.id);
    if let Some(fleet) = &state.fleet {
        runtime
            .block_on(fleet.unbind_vm_volumes("tenant-a", vm_id))
            .unwrap();
    }
    state
        .store
        .lock()
        .unwrap()
        .unbind_vm_volumes("tenant-a", vm_id)
        .unwrap();
    // Copy from it.
    let copy = Uuid::new_v4();
    let (status, body) = send(
        "POST",
        "/v1/volumes".into(),
        serde_json::json!({"id": copy, "name": format!("copy-{}", copy.simple()), "source_volume_id": disk.id}),
    );
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let copied = row_of(&state, runtime, copy).unwrap();
    assert!(std::fs::read(disk_file(&state, &copied))
        .unwrap()
        .starts_with(b"written under v0.2.0"));
    // Roll the legacy disk back to another legacy disk, then a new disk back
    // to the legacy one.
    let older = legacy_disk(&state, runtime, b"an older legacy disk");
    let current = row_of(&state, runtime, disk.id).unwrap();
    let (status, body) = send(
        "POST",
        format!("/v1/volumes/{}/rollback", disk.id),
        serde_json::json!({"source_volume_id": older.id, "expected_revision": current.revision}),
    );
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(std::fs::read(volume_backing(&state, disk.id))
        .unwrap()
        .starts_with(b"an older legacy disk"));
    let copied = row_of(&state, runtime, copy).unwrap();
    let (status, body) = send(
        "POST",
        format!("/v1/volumes/{copy}/rollback"),
        serde_json::json!({"source_volume_id": disk.id, "expected_revision": copied.revision}),
    );
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(std::fs::read(disk_file(&state, &copied))
        .unwrap()
        .starts_with(b"an older legacy disk"));
    // Its backing gone, a replay answers 503 as before.
    std::fs::rename(
        volume_backing(&state, older.id),
        volume_backing(&state, older.id).with_extension("moved"),
    )
    .unwrap();
    let (status, body) = send(
        "POST",
        "/v1/volumes".into(),
        serde_json::json!({"id": older.id, "name": older.name, "size_bytes": older.size_bytes}),
    );
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    std::fs::rename(
        volume_backing(&state, older.id).with_extension("moved"),
        volume_backing(&state, older.id),
    )
    .unwrap();
    // Delete removes the legacy file.
    for id in [disk.id, older.id, copy] {
        let (status, body) = send("DELETE", format!("/v1/volumes/{id}"), serde_json::json!({}));
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    }
    assert!(!volume_backing(&state, disk.id).exists());
    assert!(!volume_backing(&state, older.id).exists());
}

#[test]
fn legacy_disks_keep_working_on_both_stores() {
    on_both_stores(legacy_disks_keep_working);
}

/// A disk v0.2.0 left unfinished is not finished at its legacy name: the
/// create is refused without touching storage and says to delete the disk
/// and create it again, which then works; a busy one stays busy.
fn unfinished_legacy_disks_are_refused(state: AppState, runtime: &tokio::runtime::Runtime) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let disk = legacy_disk(&state, runtime, b"whatever v0.2.0 left in the file");
    let unfinished = VolumeRecord {
        id: Uuid::new_v4(),
        name: format!("unfinished-{}", Uuid::new_v4().simple()),
        status: VolumeStatus::Creating,
        revision: 1,
        ..disk.clone()
    };
    record_row(&state, runtime, &unfinished);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(volume_backing(&state, unfinished.id))
        .unwrap();
    file.set_len(unfinished.size_bytes).unwrap();
    file.write_all(b"a file at the unfinished disk's name")
        .unwrap();
    let body = serde_json::json!({"id": unfinished.id, "name": unfinished.name, "size_bytes": unfinished.size_bytes});
    let (status, answer) = post_volume(&state, runtime, "tenant-a-key", body.clone());
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert!(answer.contains("delete it and create it again"), "{answer}");
    assert!(std::fs::read(volume_backing(&state, unfinished.id))
        .unwrap()
        .starts_with(b"a file at the unfinished disk's name"));
    let row = row_of(&state, runtime, unfinished.id).unwrap();
    assert_eq!(row.status, VolumeStatus::Error);
    let delete = |id: Uuid| {
        runtime
            .block_on(request_json(
                router(state.clone()),
                "DELETE",
                &format!("/v1/volumes/{id}"),
                "tenant-a-key",
                serde_json::json!({}),
            ))
            .status()
    };
    assert_eq!(delete(unfinished.id), StatusCode::NO_CONTENT);
    let (status, answer) = post_volume(&state, runtime, "tenant-a-key", body);
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    let fresh = row_of(&state, runtime, unfinished.id).unwrap();
    assert!(std::fs::read(disk_file(&state, &fresh))
        .unwrap()
        .iter()
        .all(|byte| *byte == 0));
    // An unfinished copy whose source is gone answers that first, and is
    // still deletable.
    let gone = Uuid::new_v4();
    let stranded = VolumeRecord {
        id: Uuid::new_v4(),
        name: format!("stranded-{}", Uuid::new_v4().simple()),
        status: VolumeStatus::Creating,
        revision: 1,
        init_fingerprint: Some(format!("v1;kind=volume;source={gone};vm=;snapshot=0")),
        ..disk.clone()
    };
    record_row(&state, runtime, &stranded);
    let (status, answer) = post_volume(
        &state,
        runtime,
        "tenant-a-key",
        serde_json::json!({"id": stranded.id, "name": stranded.name, "source_volume_id": gone}),
    );
    assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
    assert_eq!(row_of(&state, runtime, stranded.id), Some(stranded.clone()));
    assert_eq!(delete(stranded.id), StatusCode::NO_CONTENT);
    // A disk v0.2.0 left busy answers busy, unchanged.
    for busy in [VolumeStatus::Copying, VolumeStatus::Deleting] {
        let row = VolumeRecord {
            id: Uuid::new_v4(),
            name: format!("busy-{}", Uuid::new_v4().simple()),
            status: busy,
            ..disk.clone()
        };
        record_row(&state, runtime, &row);
        let (status, answer) = post_volume(
            &state,
            runtime,
            "tenant-a-key",
            serde_json::json!({"id": row.id, "name": row.name, "size_bytes": row.size_bytes}),
        );
        assert_eq!(status, StatusCode::CONFLICT, "{answer}");
        assert!(answer.contains("is busy"), "{answer}");
        assert_eq!(row_of(&state, runtime, row.id).unwrap(), row);
    }
}

#[test]
fn unfinished_legacy_disks_are_refused_on_both_stores() {
    on_both_stores(unfinished_legacy_disks_are_refused);
}

/// A rollback answers with the disk it rolled back, never with a disk
/// recorded again under the same id after it.
fn rollback_answering_after_its_disk_was_replaced(
    state: AppState,
    runtime: &tokio::runtime::Runtime,
) {
    let source = new_disk(&state, runtime, "tenant-a-key", b"the rollback source");
    let target = new_disk(&state, runtime, "tenant-a-key", b"the rollback target");
    let before = row_of(&state, runtime, target).unwrap();
    let pause = ops::pause_lifecycle(&state, LifecyclePause::VolumeRollbackRead);
    let delayed = spawn_request(
        &state,
        runtime,
        "POST",
        format!("/v1/volumes/{target}/rollback"),
        serde_json::json!({"source_volume_id": source, "expected_revision": before.revision}),
    );
    runtime.block_on(pause.entered.notified());
    state
        .lifecycle_pauses
        .lock()
        .unwrap()
        .remove(&LifecyclePause::VolumeRollbackRead);
    remove_rows(&state, runtime, target);
    let (status, body) = post_volume(
        &state,
        runtime,
        "tenant-a-key",
        serde_json::json!({"id": target, "name": before.name, "size_bytes": before.size_bytes}),
    );
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let replacement = row_of(&state, runtime, target).unwrap();
    assert_ne!(replacement.backing_key, before.backing_key);
    pause.release.notify_one();
    let (status, answer) = runtime.block_on(delayed).unwrap();
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(row_of(&state, runtime, target), Some(replacement.clone()));
    assert!(std::fs::read(disk_file(&state, &replacement))
        .unwrap()
        .iter()
        .all(|byte| *byte == 0));
}

#[test]
fn a_rollback_never_answers_with_a_replaced_disk() {
    on_both_stores(rollback_answering_after_its_disk_was_replaced);
}

/// Two identical clones of one source into one new disk, where the second
/// joins the disk after the first has given back its source and before the
/// first publishes it. `publish_first` lets the first publish before the
/// second checks the disk; otherwise the second publishes first. Both
/// callers are told the disk exists, and it ends `available`.
fn identical_clones_around_a_publish(
    state: AppState,
    runtime: &tokio::runtime::Runtime,
    publish_first: bool,
) {
    let source = new_disk(&state, runtime, "tenant-a-key", b"the clone source");
    let id = Uuid::new_v4();
    let clone = serde_json::json!({"id": id, "name": format!("clone-{}", id.simple()), "source_volume_id": source});
    let published = ops::pause_lifecycle(&state, LifecyclePause::VolumePublish);
    let first = spawn_request(&state, runtime, "POST", "/v1/volumes".into(), clone.clone());
    runtime.block_on(published.entered.notified());
    state
        .lifecycle_pauses
        .lock()
        .unwrap()
        .remove(&LifecyclePause::VolumePublish);
    let second = if publish_first {
        let checked = ops::pause_lifecycle(&state, LifecyclePause::VolumeCopyCheck);
        let second = spawn_request(&state, runtime, "POST", "/v1/volumes".into(), clone);
        runtime.block_on(checked.entered.notified());
        state
            .lifecycle_pauses
            .lock()
            .unwrap()
            .remove(&LifecyclePause::VolumeCopyCheck);
        published.release.notify_one();
        let first = runtime.block_on(first).unwrap();
        checked.release.notify_one();
        let second = runtime.block_on(second).unwrap();
        assert_eq!(first.0, StatusCode::CREATED, "{}", first.1);
        second
    } else {
        let second = runtime.block_on(spawn_request(
            &state,
            runtime,
            "POST",
            "/v1/volumes".into(),
            clone,
        ));
        published.release.notify_one();
        let first = runtime.block_on(first).unwrap();
        assert_eq!(first.0, StatusCode::CREATED, "{}", first.1);
        second.unwrap()
    };
    assert_eq!(second.0, StatusCode::OK, "{}", second.1);
    let row = row_of(&state, runtime, id).unwrap();
    assert_eq!(row.status, VolumeStatus::Available);
    assert_eq!(
        row_of(&state, runtime, source).map(|row| row.status),
        Some(VolumeStatus::Available)
    );
    assert!(std::fs::read(disk_file(&state, &row))
        .unwrap()
        .starts_with(b"the clone source"));
}

#[test]
fn an_identical_clone_publishing_second_is_told_the_disk_exists() {
    on_both_stores(|state, runtime| identical_clones_around_a_publish(state, runtime, false));
}

#[test]
fn an_identical_clone_checking_after_the_publish_is_told_the_disk_exists() {
    on_both_stores(|state, runtime| identical_clones_around_a_publish(state, runtime, true));
}

/// Two identical fleet clones of one source into one new disk, where the
/// second arrives after the first published the disk and before the first
/// publishes the node's copy of the record. `first_publishes_local_first`
/// picks which of the two publishes the node's copy. Both callers are told
/// the disk exists, and both records end `available`.
fn identical_fleet_clones_around_the_local_publish(first_publishes_local_first: bool) {
    let runtime = test_runtime();
    let _guard = API_POSTGRES_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some(state) = fleet_test_state(&runtime) else {
        return;
    };
    let source = new_disk(&state, &runtime, "tenant-a-key", b"the clone source");
    let id = Uuid::new_v4();
    let clone = serde_json::json!({"id": id, "name": format!("clone-{}", id.simple()), "source_volume_id": source});
    let first_pause = ops::pause_lifecycle(&state, LifecyclePause::VolumePublishLocal);
    let first = spawn_request(
        &state,
        &runtime,
        "POST",
        "/v1/volumes".into(),
        clone.clone(),
    );
    runtime.block_on(first_pause.entered.notified());
    let (first, second) = if first_publishes_local_first {
        // The second waits at the same step, after the first published.
        let second_pause = ops::pause_lifecycle(&state, LifecyclePause::VolumePublishLocal);
        let second = spawn_request(&state, &runtime, "POST", "/v1/volumes".into(), clone);
        runtime.block_on(second_pause.entered.notified());
        state
            .lifecycle_pauses
            .lock()
            .unwrap()
            .remove(&LifecyclePause::VolumePublishLocal);
        first_pause.release.notify_one();
        let first = runtime.block_on(first).unwrap();
        second_pause.release.notify_one();
        (first, runtime.block_on(second).unwrap())
    } else {
        state
            .lifecycle_pauses
            .lock()
            .unwrap()
            .remove(&LifecyclePause::VolumePublishLocal);
        let second = runtime
            .block_on(spawn_request(
                &state,
                &runtime,
                "POST",
                "/v1/volumes".into(),
                clone,
            ))
            .unwrap();
        first_pause.release.notify_one();
        (runtime.block_on(first).unwrap(), second)
    };
    assert_eq!(first.0, StatusCode::CREATED, "{}", first.1);
    assert_eq!(second.0, StatusCode::OK, "{}", second.1);
    assert_eq!(
        row_of(&state, &runtime, id).unwrap().status,
        VolumeStatus::Available
    );
    let local = state
        .store
        .lock()
        .unwrap()
        .get_volume("tenant-a", id)
        .unwrap();
    assert_eq!(local.status, VolumeStatus::Available);
}

#[test]
fn an_identical_fleet_clone_publishing_the_node_record_second_is_told_the_disk_exists() {
    identical_fleet_clones_around_the_local_publish(false);
}

#[test]
fn an_identical_fleet_clone_publishing_the_node_record_first_is_told_the_disk_exists() {
    identical_fleet_clones_around_the_local_publish(true);
}
