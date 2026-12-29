//! What a start with `TARIT_READOPT_MAX_WAIT_SECS` does before it takes its
//! running VMs over: it asks all of them for their status, side by side, until
//! each has answered once or the wait is over. It gets their records and not
//! the supervisor, so it can only ask. The takeover then asks and decides
//! exactly as it does without the wait. It gets one thing from here: how long a
//! guest is billed that had shut down before the wait.

use crate::supervisor::{pidfd_open, STATUS_OP_TIMEOUT};
use futures_util::{stream::FuturesUnordered, FutureExt as _, StreamExt as _};
use std::collections::{HashMap, HashSet};
use std::io;
use std::time::{Duration, Instant};
use tarit_types::{VmRecord, VmStatus};
use tarit_vmm_client::{ApiRequest, ApiResponse, VmState, MAX_API_FRAME_LEN};
use tokio::io::{unix::AsyncFd, AsyncReadExt as _, AsyncWriteExt as _, Interest};
use tokio::{net::UnixStream, time};
use uuid::Uuid;

/// When a VM first answered that its guest had stopped, by its id and process.
/// Not in wall-clock time, which may be corrected during the wait.
pub(crate) type FirstStops = HashMap<(Uuid, Option<u32>), Instant>;

/// Gives the VMs that did not answer, and the first stops. All questions are
/// part of this future, so none is left, with a socket or a thread, once it has
/// returned.
pub(crate) async fn wait_for_answers(
    records: &[VmRecord],
    host_id: &str,
    max_wait: Duration,
) -> (HashSet<Uuid>, FirstStops) {
    use VmStatus::{Paused, Running, Suspended};
    let (mut silent, mut asking) = (HashSet::new(), FuturesUnordered::new());
    let mut first_stops = FirstStops::new();
    for vm in records {
        let live = vm.host_id == host_id && matches!(vm.status, Running | Paused | Suspended);
        if let (true, Some(pid), Some(socket)) = (live, vm.pid, vm.socket_path.as_deref()) {
            silent.insert(vm.id);
            let answer = until_answer_or_exit(vm.id, pid, socket);
            asking.push(answer.map(move |stopped| (vm.id, pid, stopped)));
        }
    }
    tracing::info!(
        vms = silent.len(),
        ?max_wait,
        "waiting for running VMs to answer"
    );
    let deadline = time::sleep(max_wait);
    tokio::pin!(deadline);
    let mut log = time::interval(Duration::from_secs(10));
    log.reset();
    while !silent.is_empty() {
        tokio::select! {
            Some((id, pid, stopped)) = asking.next() => {
                silent.remove(&id);
                first_stops.extend(stopped.map(|at| ((id, Some(pid)), at)));
            }
            _ = log.tick() => tracing::info!(vms = silent.len(), "still waiting for running VMs to answer"),
            () = &mut deadline => {
                tracing::warn!(vms = ?silent, ?max_wait, "running VMs did not answer");
                break;
            }
        }
    }
    (silent, first_stops)
}

/// Until the VMM has answered, its process is gone, or nobody can answer on its
/// socket. Anything else is asked again. Gives the time of the answer if it was
/// that the guest has stopped.
async fn until_answer_or_exit(id: Uuid, pid: u32, socket: &str) -> Option<Instant> {
    let answer = async {
        for question in 1.. {
            match time::timeout(STATUS_OP_TIMEOUT, ask(socket)).await {
                Ok(Ok(ApiResponse::Status(status))) => {
                    if question > 1 {
                        tracing::info!(vm = %id, question, "running VM answered when asked again");
                    }
                    return (status.state == VmState::Stopped).then(Instant::now);
                }
                Ok(Err(error)) if error.kind() == io::ErrorKind::NotFound => break,
                Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => break,
                _ => time::sleep(Duration::from_secs(1)).await,
            }
        }
        None
    };
    let process = pidfd_open(pid).and_then(|pidfd| {
        // SAFETY: the `AsyncFd` owns the pidfd, and nothing replaces or closes it.
        Ok(unsafe { AsyncFd::register_with_interest(pidfd, Interest::READABLE) }?)
    });
    match process {
        Ok(process) => tokio::select! {
            _ = process.readable() => None,
            stopped = answer => stopped,
        },
        Err(error) => {
            tracing::warn!(vm = %id, %error, "not waiting for a running VM");
            None
        }
    }
}

/// The answer to one status question. In the frames of `tarit_vmm_client`, whose
/// blocking client would need a thread for each VM.
async fn ask(socket: &str) -> io::Result<ApiResponse> {
    let request = serde_json::to_vec(&ApiRequest::Status)?;
    let mut stream = UnixStream::connect(socket).await?;
    stream.write_u32(request.len() as u32).await?;
    stream.write_all(&request).await?;
    let length = u64::from(stream.read_u32().await?);
    let mut answer = Vec::new();
    let mut frame = stream.take(length.min(MAX_API_FRAME_LEN as u64));
    frame.read_to_end(&mut answer).await?;
    Ok(serde_json::from_slice(&answer)?)
}
