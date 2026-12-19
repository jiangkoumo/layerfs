//! `workspace.mount` and its in-flight concurrency guards.
use super::serve::platform_of;
use super::values;
use layerfs_history::WorkspaceId;
use layerfs_home::lock::mutex::lock;
use layerfs_home::names::WorkspaceName;
use layerfs_home::record::token::random;
use layerfs_home::reply::outcome::{failed, shell_word, with_next, Outcome};
use layerfs_home::reply::values::required;
use layerfs_protocol::daemon::Reply;
use layerfs_protocol::sdk::{SdkRefusal, SdkValue};
use layerfs_sandbox::internal::workspace;
use layerfs_sandbox::lifecycle::registry::Mount;
use layerfs_sandbox::lifecycle::serve::WORKSPACES;
use layerfs_sandbox::record::mount_guard::{reap_and_list, reap_dead, write_new, MountingRecord};
use layerfs_sandbox::record::WorkspaceRecord;
use layerfs_sandbox::route::daemon::refusal;
use layerfs_sandbox::route::machine::Host;
use layerfs_sandbox::OperationCause;

/// A mount's `NoSuchSandbox`: `refusal` (its detail kept) with the next
/// step in its message, which agents read.
fn no_sandbox(mut refusal: SdkRefusal) -> SdkRefusal {
    refusal.message.push_str(
        ". Create a Sandbox with `layerfs sandbox create <sandbox>` and mount there: `layerfs workspace mount <project> <branch> --sandbox <sandbox>`",
    );
    refusal
}

/// A refusal of a mount after its placement: its detail says a daemon of
/// its Store runs in the Sandbox (`daemon: true`), which the caller records
/// as started (D6).
fn placed(refusal: SdkRefusal) -> SdkRefusal {
    SdkRefusal {
        detail: layerfs_home::disk::with_field(refusal.detail, "daemon", SdkValue::Bool(true)),
        ..refusal
    }
}

fn capacity_refusal(sandbox: &str, store: &str, k: u32) -> SdkRefusal {
    if layerfs_sandbox::record::built_ins::is_host(sandbox) {
        let machine = layerfs_home::names::HOST_MACHINE;
        let refusal = layerfs_home::reply::outcome::refused(
            "Capacity",
            format!(
                "this host's daemon of Store {store} already holds {k} Workspaces: unmount the ones you are done with (`layerfs workspace list --sandbox host`), or raise the host's limit with `layerfs machine update {machine} --workspaces <k>`, which the next daemon started reads",
            ),
        );
        let fix = format!(
            "layerfs machine update {machine} --workspaces {}",
            k.saturating_mul(2)
                .min(layerfs_sandbox::lifecycle::serve::MAX_WORKSPACES)
        );
        return placed(layerfs_home::reply::outcome::with_fix(refusal, fix));
    }
    let refusal = layerfs_home::reply::outcome::refused(
        "Capacity",
        format!(
            "Sandbox {sandbox}'s daemon of Store {store} already holds {k} Workspaces. Create a new Sandbox with `layerfs sandbox create` and mount there, or list this one's Workspaces with `layerfs workspace list --sandbox {sandbox}` and unmount the ones you are done with (`layerfs workspace unmount <workspace>`)",
        ),
    );
    let fix = format!("layerfs workspace list --sandbox {}", shell_word(sandbox));
    placed(layerfs_home::reply::outcome::with_fix(refusal, fix))
}

/// `workspace.mount(project, branch, { sandbox, name, writeback, force })`: a new
/// Workspace of `branch` of the call's project (`host.project` in
/// `host.store`) in Sandbox `sandbox`, which must be running; its
/// `sandbox`, `path`, `name`, `image`, `platform` and `runtime`. The daemon
/// of the project's Store in that Sandbox is placed first
/// (`layerfs_sandbox::route::place`: started there, holding at most
/// `workspaces` (K, default [`WORKSPACES`]), when none runs). Refused
/// `NoSuchSandbox` (no such Sandbox, or it ended), `Exists` (a Workspace of
/// that name is mounted in the Sandbox, by any daemon) and `Capacity` (the
/// Store's daemon holds K), each naming the calls to make instead. Only the
/// Sandbox's own guard is taken for short reservation, admission and final
/// recording; daemon placement, bind and kernel mount run without holding it.
/// The daemon finds the Branch by its project's name on its own Store
/// reader (#64): this process reads no Store, and a missing project or
/// Branch is the daemon's `NoSuchProject` or `NoSuchBranch`. `writeback`
/// asks the daemon for the kernel's writeback cache, and `allow_other`
/// (#1207) for a host mount other identities enter; its `Unsupported`
/// refusal of either is the call's answer. `force` lets the placement end a daemon
/// that gave no answer in time (one-root §3.4a) or a host daemon of
/// another build that serves Workspaces, closing them (§3.4). A refusal
/// after the placement says a daemon runs (`daemon: true`). A host mount's
/// `target` (`--path`) is the existing empty folder its caller checked: the
/// daemon mounts there instead of in the environment's mount home, and the
/// Workspace's record keeps that path.
pub fn mount(
    host: &Host,
    branch: Option<&str>,
    name: Option<&str>,
    ((writeback, allow_other), force, workspaces, target): (
        (bool, bool),
        bool,
        Option<u32>,
        Option<&str>,
    ),
    caller: Option<&str>,
) -> Outcome {
    let branch = required(branch, "branch")?;
    let sandbox = match host.sandbox.as_deref() {
        Some(id) if !id.is_empty() => id,
        _ => {
            return Err(layerfs_home::reply::outcome::refused(
                "InvalidInput",
                "workspace.mount names its Sandbox: `layerfs workspace mount <project> <branch> --sandbox <sandbox>`, with a Sandbox from `layerfs sandbox create` or `layerfs sandbox list`",
            ))
        }
    };
    if branch == "main" {
        // main is the project's line of Layers, not a Branch (#535 terminal pass)
        return Err(layerfs_home::reply::outcome::refused(
            "InvalidInput",
            "main is the project's published line, not a Branch, and is not mounted: fork a Branch from it with `layerfs branch fork <project> <name>` and mount that",
        ));
    }
    let directory = layerfs_sandbox::record::discovery::sandbox_dir(host)?;
    let missing = || {
        no_sandbox(layerfs_home::reply::outcome::refused(
            "NoSuchSandbox",
            format!("no Sandbox {sandbox} runs on this machine"),
        ))
    };
    if layerfs_sandbox::record::discovery::started(&directory)?.is_none() {
        return Err(missing());
    }
    let name = match name {
        Some(text) => Some(WorkspaceName::parse(text)?),
        None => None,
    };
    let id = WorkspaceId::from_authority(random()?).map_err(failed)?;
    let id_hex = layerfs_protocol::sdk::hex(id.as_slice());
    reap_dead(host, &directory, Some(&host.store))?;
    let (saved, mut mounting, mount_hold) = {
        let _guard = layerfs_store::data::project::record::discovery::guard(&directory)?;
        // Under a short guard: reap dead-owner placeholders, check Sandbox state
        // and duplicate names across mounted and mounting Workspaces, then reserve.
        let Some(saved) = layerfs_sandbox::record::discovery::started(&directory)? else {
            return Err(missing());
        };
        let mountings = reap_and_list(&directory)?;
        if let Some(name) = name.as_ref() {
            super::unmount::reclaim_if_gone(host, &directory, |record| {
                record.name() == Some(name.as_str())
            })?;
        }
        let workspaces_now = layerfs_sandbox::record::discovery::workspaces(&directory)?;
        free(sandbox, &workspaces_now, &mountings, name.as_ref())?;
        let mounting = MountingRecord::new(
            id_hex,
            host.store.clone(),
            name.as_ref().map(|n| n.as_str().to_owned()),
            host.project.clone(),
            Some(branch.to_owned()),
        );
        let mount_hold = write_new(&directory, &mounting)?;
        (saved, mounting, mount_hold)
    };
    let k = workspaces.unwrap_or(WORKSPACES);
    let (state, _) = layerfs_sandbox::route::place::place(host, k, force).map_err(|refusal| {
        match refusal.code.as_str() {
            "NoSuchSandbox" => no_sandbox(refusal),
            _ => refusal,
        }
    })?;
    reap_dead(host, &directory, Some(&host.store))?;
    {
        let _guard = layerfs_store::data::project::record::discovery::guard(&directory)?;
        // Re-check capacity against both finalized records and already-admitted mounts,
        // then release the guard before slow daemon bind and kernel mount.
        let mountings = reap_and_list(&directory)?;
        let workspaces_now = layerfs_sandbox::record::discovery::workspaces(&directory)?;
        let held_mounted = (workspaces_now.iter())
            .filter(|(_, record)| record.store() == Some(state.store.as_str()))
            .count();
        let held_mounting = (mountings.iter())
            .filter(|record| record.admitted && record.store == state.store)
            .count();
        if held_mounted + held_mounting >= state.workspaces as usize {
            return Err(capacity_refusal(sandbox, &state.store, state.workspaces));
        }
        mount_hold.mark_admitted(&mut mounting)?;
    }
    let project = host.project.as_str();
    let mounted = {
        let mut control = state.controls.lend().map_err(placed)?;
        // The place the mount records, from the records under the same home
        // the Store uses: this Sandbox's machine and generation and that
        // machine's current incarnation. The daemon that binds the mount
        // registers them beside its Workspace, so a later machine
        // incarnation or the Sandbox tombstone can prove the mount dead.
        let home = layerfs_store::data::project::record::discovery::home_of(Some(&host.home))?;
        let place = layerfs_sandbox::record::mount_place(&home, &directory, sandbox)?;
        workspace(&mut control)
            .placed(place)
            .with_writeback(writeback)
            .with_allow_other(allow_other)
            .at_target(target.map(str::to_owned))
            .mount_named(
                id,
                (project, branch),
                name.as_ref().map(WorkspaceName::as_str),
            )
    };
    let mounted = mounted.map_err(|failure| match (&failure.bound, &failure.failure.cause) {
        // the daemon's lookup refusal, nothing bound: the call's answer
        (None, OperationCause::Unexpected(Reply::SdkRefused(refusal))) => placed(refusal.clone()),
        // its refusal of a writeback or allow_other attach (`Unsupported`),
        // after which it released the bind unless that Workspace has changes
        (Some(bound), OperationCause::Unexpected(Reply::SdkRefused(refusal))) => {
            placed(still_bound(refusal.clone(), sandbox, bound))
        }
        _ => placed(refusal::mount_failure(failure)),
    })?;
    let mut value = values::mounted(&mounted, branch);
    if let SdkValue::Map(fields) = &mut value {
        let shown = name.as_ref().map(|name| name.to_string());
        fields.push(("sandbox".to_owned(), SdkValue::text(state.id.as_str())));
        fields.push(("container".to_owned(), SdkValue::text(state.name.as_str())));
        fields.push((
            "project".to_owned(),
            SdkValue::text(format!("{}/{project}", state.store)),
        ));
        // its environment's record says which image it runs
        fields.push((
            "image".to_owned(),
            SdkValue::text(saved.image().unwrap_or_default()),
        ));
        // what its record names (#529)
        fields.push(("platform".to_owned(), platform_of(&saved)));
        fields.push((
            "runtime".to_owned(),
            SdkValue::text(layerfs_sandbox::backend::select::runtime_name(&saved)),
        ));
        fields.push(("name".to_owned(), SdkValue::opt_text(shown)));
    }
    let name = name.as_ref().map(WorkspaceName::as_str);
    {
        let _guard = layerfs_store::data::project::record::discovery::guard(&directory)?;
        layerfs_sandbox::record::discovery::save_workspace(
            &state,
            &mounted,
            (project, branch),
            name,
            caller,
        )
        .map_err(placed)?;
        mount_hold.remove();
    }
    lock(&state.mounts)?.insert(
        mounted.ready.directory.clone(),
        Mount {
            workspace: mounted,
            branch: branch.to_owned(),
        },
    );
    Ok(value)
}

/// A refused writeback attach whose bind the daemon kept (`released:
/// false`: the Workspace has changes): the refusal says so, names the
/// Workspace (`next.workspace`, its id) and how to end it. It is bound but
/// not mounted and not recorded, so no Workspace handle names it; only a
/// forced `sandbox remove` ends it, discarding its changes with the rest
/// of the Sandbox.
pub fn still_bound(
    refusal: SdkRefusal,
    sandbox: &str,
    bound: &layerfs_sandbox::BoundWorkspace,
) -> SdkRefusal {
    if refusal.detail.get("released") != Some(&SdkValue::Bool(false)) {
        return refusal;
    }
    let id = layerfs_protocol::sdk::hex(&bound.token.workspace.to_bytes());
    let mut refusal = with_next(refusal, "workspace", SdkValue::text(&id));
    refusal.message.push_str(&format!(
        "; Workspace {id} stays bound in Sandbox {sandbox} with changes, not mounted: no Workspace handle names it, and `layerfs sandbox remove {sandbox} --force` ends it, discarding its changes and every other Workspace of that Sandbox"
    ));
    layerfs_home::reply::outcome::with_fix(
        refusal,
        format!("layerfs sandbox remove {} --force", shell_word(sandbox)),
    )
}

/// Refused `Exists` when one of Sandbox `sandbox`'s Workspace records or
/// in-flight mounts carries `name` (#536 C3).
fn free(
    sandbox: &str,
    records: &[(std::path::PathBuf, WorkspaceRecord)],
    mountings: &[MountingRecord],
    name: Option<&WorkspaceName>,
) -> Result<(), SdkRefusal> {
    let Some(name) = name else {
        return Ok(());
    };
    let taken = (records.iter()).any(|(_, record)| record.name() == Some(name.as_str()))
        || (mountings.iter()).any(|record| record.name.as_deref() == Some(name.as_str()));
    if taken {
        return Err(layerfs_home::reply::outcome::refused(
            "Exists",
            format!("Sandbox {sandbox} already has a Workspace named {name}: pick another name, or unmount `{sandbox}:{name}` first"),
        ));
    }
    Ok(())
}
