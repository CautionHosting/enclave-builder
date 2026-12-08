// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Trusted release publication; never part of an ordinary per-application build.
//!
//! Retain reviewed release locks outside S3 and pass each via `--accepted-lock`.
//! The output lock is NOT implicitly trusted; pass it explicitly to reuse it.
//! Without an accepted mapping, compile the pinned source recipe locally instead
//! of trusting an S3 index. Publication never activates a release.

#![recursion_limit = "256"]
#![allow(
    clippy::redundant_field_names,
    reason = "generated dterror context mirrors trip redundant_field_names"
)]

use clap::Parser;
use dterror::ResultExt;
use enclave_builder::{
    build,
    components::{
        recipe, sha256,
        store::{build_key, S3ComponentStore},
        validate_commit, ArtifactFile, Component, ComponentArtifact, ComponentSet, ComponentSpec,
        MAX_ARTIFACT_SIZE, MAX_MANIFEST_SIZE,
    },
};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const LAYOUT_MARKER: &str = "builder-layout-v1";
const BUILDER_PATH: &str = "src/enclave-builder";
const TAP_FILES: [&str; 4] = ["Cargo.toml", "Cargo.lock", "src/main.rs", "src/vsock.rs"];

/// Paths in the selected Git tree, not in the publisher's own source checkout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PublisherLayout {
    LegacyPlatform,
    // Transitional source trees physically contained the builder before extraction.
    // Retain them for historical source selection, not for current gitlink-based
    // Platform checkouts: Git tree reads deliberately do not traverse submodules.
    NestedBuilder,
    StandaloneBuilder,
}

impl PublisherLayout {
    fn template_directory(self) -> &'static str {
        match self {
            Self::LegacyPlatform | Self::NestedBuilder => "src/enclave-builder/templates",
            Self::StandaloneBuilder => "templates",
        }
    }

    fn recipe_path(self, component: Component) -> String {
        match self {
            Self::NestedBuilder => format!("{BUILDER_PATH}/{}", component.containerfile_path()),
            Self::LegacyPlatform | Self::StandaloneBuilder => component.containerfile_path(),
        }
    }

    fn tap_directory(self) -> &'static str {
        match self {
            Self::NestedBuilder => "src/enclave-builder/src/tap-framer",
            Self::LegacyPlatform | Self::StandaloneBuilder => "src/tap-framer",
        }
    }

    fn clean_paths(self) -> Vec<String> {
        let mut paths = vec![
            LAYOUT_MARKER.to_owned(),
            format!("{BUILDER_PATH}/{LAYOUT_MARKER}"),
            self.template_directory().to_owned(),
            self.tap_directory().to_owned(),
        ];
        paths.extend(Component::ALL.map(|component| self.recipe_path(component)));
        paths
    }
}

#[derive(Debug, Parser)]
#[command(
    about = "Build missing pinned service components and publish an immutable S3 set; does not activate it"
)]
struct Arguments {
    /// Print resolved tool commits and repositories as JSON without publication I/O.
    #[arg(long, exclusive = true)]
    print_inputs: bool,
    #[command(flatten)]
    publication: Option<PublicationArguments>,
}

#[derive(Debug, clap::Args)]
struct PublicationArguments {
    /// Existing destination bucket. No bucket creation, deletion or lifecycle changes.
    #[arg(long)]
    bucket: String,
    /// Selected platform or standalone builder Git root (not the templates directory).
    #[arg(long)]
    framework_source: PathBuf,
    /// Exact lowercase 40-character framework HEAD, never a branch/tag.
    #[arg(long)]
    framework_commit: String,
    /// EnclaveOS repository root checked out at --enclave-commit.
    #[arg(long)]
    enclave_source: PathBuf,
    /// Exact EnclaveOS pin; defaults to ENCLAVEOS_COMMIT or the framework default.
    #[arg(long, default_value_t = build::resolve_enclaveos_commit())]
    enclave_commit: String,
    #[arg(long, default_value_t = build::resolve_bootproof_commit())]
    bootproof_commit: String,
    #[arg(long, default_value_t = build::resolve_steve_commit())]
    steve_commit: String,
    #[arg(long, default_value_t = build::resolve_locksmith_commit())]
    locksmith_commit: String,
    /// Atomic local manifest write after all uploads and verification succeed.
    #[arg(long)]
    output_lock: PathBuf,
    /// Trusted local release manifest; repeat for retained historical releases.
    /// Conflicting accepted outputs for one spec fail before S3 access.
    #[arg(long)]
    accepted_lock: Vec<PathBuf>,
    /// Keep private stdout/stderr build logs here; never print subprocess output.
    #[arg(long, default_value = "component-build-logs")]
    build_log_dir: PathBuf,
    /// Optional explicit AWS region; otherwise use the standard AWS config chain.
    #[arg(long)]
    region: Option<String>,
}

#[derive(Debug, thiserror::Error, dterror::CtxError)]
enum PrepareError {
    #[error("could not {operation} [{location}]")]
    Operation {
        operation: &'static str,
        #[location]
        location: dterror::Location,
        #[source]
        source: dterror::BoxError,
    },
    #[error("component preparation rejected {reason} [{location}]")]
    Invalid {
        reason: &'static str,
        location: dterror::Location,
    },
    #[error("{program} failed with status {status}; inspect {log} [{location}]")]
    Command {
        program: &'static str,
        status: std::process::ExitStatus,
        log: PathBuf,
        location: dterror::Location,
    },
}

#[track_caller]
fn invalid(reason: &'static str) -> PrepareError {
    PrepareError::Invalid {
        reason,
        location: std::panic::Location::caller(),
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match prepare(Arguments::parse()).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[tracing::instrument(skip_all, err)]
async fn prepare(args: Arguments) -> Result<(), PrepareError> {
    use PrepareErrorCtx as Ctx;
    if args.print_inputs {
        let mut stdout = std::io::stdout().lock();
        serde_json::to_writer(&mut stdout, &build::resolve_tool_commits())
            .with_context(Ctx::operation("write resolved tool inputs"))?;
        return stdout
            .flush()
            .with_context(Ctx::operation("flush resolved tool inputs"));
    }
    let args = args
        .publication
        .ok_or_else(|| invalid("missing publication arguments"))?;
    let accepted = load_accepted_locks(&args.accepted_lock)?;
    for commit in [
        &args.framework_commit,
        &args.enclave_commit,
        &args.bootproof_commit,
        &args.steve_commit,
        &args.locksmith_commit,
    ] {
        validate_commit(commit).with_context(Ctx::operation("validate selected revision"))?;
    }
    if args.bucket.is_empty()
        || args
            .bucket
            .bytes()
            .any(|b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-'))
    {
        return Err(invalid("bucket name"));
    }
    validate_checkout(&args.enclave_source, &args.enclave_commit, &["."])?;
    let workspace =
        tempfile::tempdir().with_context(Ctx::operation("create disposable build workspace"))?;
    let context = workspace.path().join("context");
    std::fs::create_dir(&context).with_context(Ctx::operation("create build context"))?;
    let (template, recipes) =
        snapshot_framework(&args.framework_source, &args.framework_commit, &context)?;
    snapshot_enclave(
        &args.enclave_source,
        &args.enclave_commit,
        &context.join("enclave"),
        workspace.path(),
    )?;
    let mut specs = BTreeMap::new();
    for (component, commit) in [
        (Component::Init, &args.enclave_commit),
        (Component::Bootproof, &args.bootproof_commit),
        (Component::Steve, &args.steve_commit),
        (Component::Locksmith, &args.locksmith_commit),
        (Component::TapFramer, &args.framework_commit),
    ] {
        let source = recipe::source_subdir(&template, component).map(|path| context.join(path));
        let spec = ComponentSpec::from_inputs(
            component,
            commit,
            &template,
            source.as_deref(),
            recipes.get(&component).map(String::as_str),
        )
        .with_context(Ctx::operation("resolve component inputs"))?;
        specs.insert(component, spec);
    }
    let mut config = aws_config::defaults(aws_config::BehaviorVersion::latest());
    if let Some(region) = args.region {
        config = config.region(aws_config::Region::new(region));
    }
    let config = config.load().await;
    let store = S3ComponentStore::new(aws_sdk_s3::Client::new(&config), args.bucket.clone());
    let mut components = BTreeMap::new();
    for (component, spec) in specs {
        let trusted =
            accepted.get(&build_key(&spec).with_context(Ctx::operation("identify selected spec"))?);
        let existing = resolve_reusable_build(&store, &spec, trusted).await?;
        let artifact = match existing {
            Some(artifact) => {
                eprintln!("{component}: verified reuse (no compilation)");
                artifact
            }
            None => {
                eprintln!("{component}: missing outputs or descriptor; compiling pinned recipe");
                let files = compile_component(
                    &spec,
                    &template,
                    &context,
                    workspace.path(),
                    &args.build_log_dir,
                    recipes.get(&component).map(String::as_str),
                )?;
                let artifact = checked_outputs(spec, &files, trusted)?;
                store
                    .publish_build(&artifact, &files)
                    .await
                    .with_context(Ctx::operation("publish immutable compiler outputs"))?;
                artifact
            }
        };
        components.insert(component, artifact);
    }
    let set = ComponentSet::new(components)
        .with_context(Ctx::operation("validate completed component set"))?;
    let digest = store
        .publish_set(&set)
        .await
        .with_context(Ctx::operation("publish verified component set"))?;
    write_lock(&args.output_lock, &set, &digest)?;
    println!("{digest}");
    println!(
        "Activate verified set: export COMPONENTS_S3_BUCKET={} COMPONENT_SET_SHA256={digest}",
        args.bucket
    );
    Ok(())
}

#[tracing::instrument(skip_all, err)]
async fn resolve_reusable_build(
    store: &S3ComponentStore,
    spec: &ComponentSpec,
    trusted: Option<&ComponentArtifact>,
) -> Result<Option<ComponentArtifact>, PrepareError> {
    use PrepareErrorCtx as Ctx;
    if let Some(trusted) = trusted {
        Ok(store
            .load_accepted_build(trusted)
            .await
            .with_context(Ctx::operation("resolve trusted historical build"))?
            .then(|| trusted.clone()))
    } else {
        eprintln!(
            "{}: no accepted lock mapping; pinned-source compilation required for qualification",
            spec.component()
        );
        Ok(None)
    }
}

#[tracing::instrument(skip_all, err)]
fn load_accepted_locks(
    paths: &[PathBuf],
) -> Result<BTreeMap<String, ComponentArtifact>, PrepareError> {
    use PrepareErrorCtx as Ctx;
    let mut accepted = BTreeMap::new();
    for path in paths {
        let file =
            std::fs::File::open(path).with_context(Ctx::operation("open trusted release lock"))?;
        let mut bytes = Vec::new();
        file.take(MAX_MANIFEST_SIZE as u64 + 1)
            .read_to_end(&mut bytes)
            .with_context(Ctx::operation("read bounded trusted release lock"))?;
        if bytes.len() > MAX_MANIFEST_SIZE {
            return Err(invalid("trusted release lock exceeds size limit"));
        }
        let set: ComponentSet = serde_json::from_slice(&bytes)
            .with_context(Ctx::operation("parse trusted release lock"))?;
        set.validate()
            .with_context(Ctx::operation("validate trusted release lock"))?;
        for artifact in set.components().values() {
            let key = build_key(artifact.spec())
                .with_context(Ctx::operation("identify accepted build spec"))?;
            if let Some(previous) = accepted.insert(key, artifact.clone()) {
                if &previous != artifact {
                    return Err(invalid(
                        "inconsistent accepted outputs for the same build spec",
                    ));
                }
            }
        }
    }
    Ok(accepted)
}

#[tracing::instrument(skip_all, err)]
fn checked_outputs(
    spec: ComponentSpec,
    files: &BTreeMap<String, Vec<u8>>,
    accepted: Option<&ComponentArtifact>,
) -> Result<ComponentArtifact, PrepareError> {
    use PrepareErrorCtx as Ctx;
    let descriptors = files
        .iter()
        .map(|(name, bytes)| ArtifactFile::from_bytes(bytes).map(|file| (name.clone(), file)))
        .collect::<Result<BTreeMap<_, _>, _>>()
        .with_context(Ctx::operation("describe compiler outputs"))?;
    let artifact = ComponentArtifact::new(spec, descriptors)
        .with_context(Ctx::operation("validate compiler output set"))?;
    if accepted.is_some_and(|accepted| accepted != &artifact) {
        return Err(invalid(
            "rebuilt bytes differ from trusted accepted outputs",
        ));
    }
    Ok(artifact)
}

#[tracing::instrument(skip_all, err)]
fn git_bytes(root: &Path, args: &[&str]) -> Result<Vec<u8>, PrepareError> {
    use PrepareErrorCtx as Ctx;
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .output()
        .with_context(Ctx::operation("run git source inspection"))?;
    if !output.status.success() {
        return Err(invalid("git source inspection failed"));
    }
    Ok(output.stdout)
}

#[tracing::instrument(skip_all, err)]
fn git_file_bytes(root: &Path, commit: &str, path: &str) -> Result<Vec<u8>, PrepareError> {
    let entry = git_bytes(root, &["ls-tree", "-z", commit, "--", path])?;
    if !entry.starts_with(b"100644 blob ") && !entry.starts_with(b"100755 blob ") {
        return Err(invalid("selected source input must be a regular Git file"));
    }
    git_bytes(root, &["show", &format!("{commit}:{path}")])
}

#[tracing::instrument(skip_all, err)]
fn git_layout_marker(root: &Path, commit: &str, path: &str) -> Result<bool, PrepareError> {
    let entry = git_bytes(root, &["ls-tree", "-z", commit, "--", path])?;
    if entry.is_empty() {
        return Ok(false);
    }
    let regular = entry.starts_with(b"100644 blob ") || entry.starts_with(b"100755 blob ");
    if !regular || git_bytes(root, &["show", &format!("{commit}:{path}")])? != b"1\n" {
        return Err(invalid(
            "builder layout marker must be a regular file containing exactly 1 newline",
        ));
    }
    Ok(true)
}

#[tracing::instrument(skip_all, err)]
fn publisher_layout(root: &Path, commit: &str) -> Result<PublisherLayout, PrepareError> {
    use PrepareErrorCtx as Ctx;
    validate_commit(commit).with_context(Ctx::operation("validate layout revision"))?;
    let standalone = git_layout_marker(root, commit, LAYOUT_MARKER)?;
    let nested = git_layout_marker(root, commit, &format!("{BUILDER_PATH}/{LAYOUT_MARKER}"))?;
    match (standalone, nested) {
        (true, false) => Ok(PublisherLayout::StandaloneBuilder),
        (false, true) => Ok(PublisherLayout::NestedBuilder),
        (false, false) => Ok(PublisherLayout::LegacyPlatform),
        (true, true) => Err(invalid("ambiguous builder layout markers")),
    }
}

#[tracing::instrument(skip_all, err)]
fn snapshot_framework(
    root: &Path,
    commit: &str,
    context: &Path,
) -> Result<(String, BTreeMap<Component, String>), PrepareError> {
    use PrepareErrorCtx as Ctx;
    let layout = publisher_layout(root, commit)?;
    let paths = layout.clean_paths();
    let paths = paths.iter().map(String::as_str).collect::<Vec<_>>();
    validate_checkout(root, commit, &paths)?;
    let template_path = format!("{}/Containerfile.eif", layout.template_directory());
    let template = String::from_utf8(git_file_bytes(root, commit, &template_path)?)
        .with_context(Ctx::operation("decode selected template"))?;
    let mut recipes = BTreeMap::new();
    for component in Component::ALL {
        if template.contains(component.containerfile_marker()) {
            let recipe_path = layout.recipe_path(component);
            let recipe = String::from_utf8(git_file_bytes(root, commit, &recipe_path)?)
                .with_context(Ctx::operation(
                    "decode selected standalone component recipe",
                ))?;
            recipes.insert(component, recipe);
        }
    }
    let tap = context.join(
        recipe::source_subdir(&template, Component::TapFramer)
            .ok_or_else(|| invalid("missing tap source path"))?,
    );
    for name in TAP_FILES {
        let path = tap.join(name);
        let parent = path.parent().ok_or_else(|| invalid("tap source path"))?;
        std::fs::create_dir_all(parent)
            .with_context(Ctx::operation("create tap source directory"))?;
        let tap_directory = layout.tap_directory();
        let bytes = git_file_bytes(root, commit, &format!("{tap_directory}/{name}"))?;
        std::fs::write(&path, bytes).with_context(Ctx::operation("stage pinned tap source"))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .with_context(Ctx::operation("normalize tap source mode"))?;
    }
    Ok((template, recipes))
}

#[tracing::instrument(skip_all, err)]
fn validate_checkout(root: &Path, commit: &str, paths: &[&str]) -> Result<(), PrepareError> {
    use PrepareErrorCtx as Ctx;
    validate_commit(commit).with_context(Ctx::operation("validate checkout pin"))?;
    let actual_root = root
        .canonicalize()
        .with_context(Ctx::operation("resolve checkout root"))?;
    let top = git_bytes(root, &["rev-parse", "--show-toplevel"])?;
    let top = String::from_utf8(top).with_context(Ctx::operation("decode git root"))?;
    if Path::new(top.trim())
        .canonicalize()
        .with_context(Ctx::operation("resolve git root"))?
        != actual_root
    {
        return Err(invalid("source must be a git repository root"));
    }
    if git_bytes(root, &["rev-parse", "HEAD"])?.strip_suffix(b"\n") != Some(commit.as_bytes()) {
        return Err(invalid("checkout HEAD differs from selected revision"));
    }
    let mut args = vec!["status", "--porcelain=v1", "--untracked-files=all", "--"];
    args.extend_from_slice(paths);
    if !git_bytes(root, &args)?.is_empty() {
        return Err(invalid("selected source paths are dirty"));
    }
    Ok(())
}

#[tracing::instrument(skip_all, err)]
fn snapshot_enclave(
    root: &Path,
    commit: &str,
    destination: &Path,
    workspace: &Path,
) -> Result<(), PrepareError> {
    use PrepareErrorCtx as Ctx;
    let archive_path = workspace.join("enclave.tar");
    let status = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["archive", "--format=tar", "--output"])
        .arg(&archive_path)
        .arg(commit)
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(Ctx::operation("archive pinned enclave source"))?;
    if !status.success() {
        return Err(invalid("git archive failed"));
    }
    std::fs::create_dir_all(destination)
        .with_context(Ctx::operation("create enclave source directory"))?;
    let file = std::fs::File::open(&archive_path)
        .with_context(Ctx::operation("open enclave source snapshot"))?;
    let mut archive = tar::Archive::new(file);
    archive
        .unpack(destination)
        .with_context(Ctx::operation("extract enclave source snapshot"))?;
    Ok(())
}

#[tracing::instrument(skip_all)]
fn docker_arguments(context: &Path, output: &Path) -> Vec<OsString> {
    vec![
        "buildx".into(),
        "build".into(),
        "--platform".into(),
        "linux/amd64".into(),
        "--target".into(),
        "output".into(),
        "--output".into(),
        format!("type=local,dest={}", output.display()).into(),
        "--file".into(),
        context.join("Containerfile").into_os_string(),
        context.as_os_str().to_owned(),
    ]
}

/// Bounds Go execution parallelism to mitigate bundled client startup crashes.
/// Build-daemon and component-compiler parallelism remain unchanged.
#[tracing::instrument(skip_all)]
fn compiler_command(context: &Path, output: &Path) -> Command {
    let mut command = Command::new("docker");
    command
        .args(docker_arguments(context, output))
        .env("GOMAXPROCS", "2");
    command
}

#[tracing::instrument(skip_all, err)]
fn compile_component(
    spec: &ComponentSpec,
    template: &str,
    context: &Path,
    workspace: &Path,
    log_dir: &Path,
    component_recipe: Option<&str>,
) -> Result<BTreeMap<String, Vec<u8>>, PrepareError> {
    use PrepareErrorCtx as Ctx;
    let component = spec.component();
    let rendered =
        recipe::render_component(template, component, spec.source_commit(), component_recipe)
            .with_context(Ctx::operation("render pinned compiler recipe"))?;
    let source = recipe::source_subdir(template, component).map(|path| context.join(path));
    if &ComponentSpec::from_inputs(
        component,
        spec.source_commit(),
        template,
        source.as_deref(),
        component_recipe,
    )
    .with_context(Ctx::operation("recheck staged compiler inputs"))?
        != spec
    {
        return Err(invalid("staged source changed"));
    }
    std::fs::write(context.join("Containerfile"), rendered)
        .with_context(Ctx::operation("write standalone compiler recipe"))?;
    let output = workspace.join(format!("output-{component}"));
    std::fs::create_dir(&output)
        .with_context(Ctx::operation("create compiler output directory"))?;
    std::fs::create_dir_all(log_dir)
        .with_context(Ctx::operation("create private build log directory"))?;
    let log = tempfile::Builder::new()
        .prefix(&format!("{component}-"))
        .suffix(".log")
        .tempfile_in(log_dir)
        .with_context(Ctx::operation("create private build log"))?;
    let (log_file, log_path) = log
        .keep()
        .with_context(Ctx::operation("retain build log"))?;
    let stderr = log_file
        .try_clone()
        .with_context(Ctx::operation("open compiler stderr log"))?;
    let status = compiler_command(context, &output)
        .stdin(Stdio::null())
        .stdout(log_file)
        .stderr(stderr)
        .status()
        .with_context(Ctx::operation("start component compiler"))?;
    eprintln!(
        "{component}: compiler exit {status}; log {}",
        log_path.display()
    );
    if !status.success() {
        return Err(PrepareError::Command {
            program: "docker buildx",
            status,
            log: log_path,
            location: std::panic::Location::caller(),
        });
    }
    if &ComponentSpec::from_inputs(
        component,
        spec.source_commit(),
        template,
        source.as_deref(),
        component_recipe,
    )
    .with_context(Ctx::operation("recheck compiler source snapshot"))?
        != spec
    {
        return Err(invalid("compiler source snapshot changed"));
    }
    let mut files = BTreeMap::new();
    for filename in component.filenames() {
        let path = output.join(filename);
        let metadata = std::fs::symlink_metadata(&path)
            .with_context(Ctx::operation("inspect compiled artifact"))?;
        if !metadata.is_file()
            || metadata.permissions().mode() & 0o111 == 0
            || metadata.len() == 0
            || metadata.len() > MAX_ARTIFACT_SIZE
        {
            return Err(invalid(
                "compiler output must be a bounded nonempty regular executable",
            ));
        }
        let file =
            std::fs::File::open(&path).with_context(Ctx::operation("open compiler output"))?;
        let mut bytes = Vec::new();
        file.take(MAX_ARTIFACT_SIZE + 1)
            .read_to_end(&mut bytes)
            .with_context(Ctx::operation("read bounded compiler output"))?;
        if bytes.len() as u64 != metadata.len() {
            return Err(invalid("compiler output length changed"));
        }
        files.insert((*filename).to_owned(), bytes);
    }
    Ok(files)
}

#[tracing::instrument(skip_all, err)]
fn write_lock(path: &Path, set: &ComponentSet, digest: &str) -> Result<(), PrepareError> {
    use PrepareErrorCtx as Ctx;
    let bytes = set
        .canonical_bytes()
        .with_context(Ctx::operation("validate local lock"))?;
    if sha256(&bytes) != digest {
        return Err(invalid("local lock digest mismatch"));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)
        .with_context(Ctx::operation("create atomic lock staging file"))?;
    file.write_all(&bytes)
        .with_context(Ctx::operation("write validated lock"))?;
    file.as_file()
        .sync_all()
        .with_context(Ctx::operation("sync validated lock"))?;
    file.persist(path)
        .with_context(Ctx::operation("atomically publish local lock"))?;
    std::fs::File::open(parent)
        .and_then(|file| file.sync_all())
        .with_context(Ctx::operation("sync lock directory"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiler_client_bounds_go_parallelism_without_changing_recipe_arguments() {
        use std::ffi::OsStr;

        let context = Path::new("/context");
        let output = Path::new("/outputs");
        let command = compiler_command(context, output);
        assert_eq!(command.get_program(), OsStr::new("docker"));
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            docker_arguments(context, output)
        );
        assert_eq!(
            command.get_envs().collect::<Vec<_>>(),
            vec![(OsStr::new("GOMAXPROCS"), Some(OsStr::new("2")))]
        );
    }

    fn test_set() -> ComponentSet {
        ComponentSet::new(
            Component::REQUIRED
                .into_iter()
                .map(|component| {
                    let spec = ComponentSpec::new(
                        component,
                        "a".repeat(40),
                        sha256(b"recipe"),
                        component.source_subdir().map(|_| sha256(b"source")),
                    )
                    .unwrap();
                    let files = component
                        .filenames()
                        .iter()
                        .map(|name| {
                            (
                                (*name).to_owned(),
                                ArtifactFile::from_bytes(b"binary").unwrap(),
                            )
                        })
                        .collect();
                    (component, ComponentArtifact::new(spec, files).unwrap())
                })
                .collect(),
        )
        .unwrap()
    }

    async fn read_fixture(
        objects: BTreeMap<String, Vec<u8>>,
    ) -> (
        S3ComponentStore,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<Vec<String>>,
    ) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let (finish, mut finished) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let mut reads = Vec::new();
            loop {
                let (mut stream, _) = tokio::select! {
                    _ = &mut finished => return reads,
                    connection = listener.accept() => connection.unwrap(),
                };
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    let mut reader = BufReader::new(&mut stream);
                    let mut request = String::new();
                    loop {
                        assert!(reader.read_line(&mut request).await.unwrap() > 0);
                        assert!(request.len() < 65536);
                        if request.ends_with("\r\n\r\n") {
                            break;
                        }
                    }
                    let mut words = request.split_whitespace();
                    assert_eq!(words.next(), Some("GET"), "selection must never write");
                    let key = words
                        .next()
                        .unwrap()
                        .split('?')
                        .next()
                        .unwrap()
                        .strip_prefix("/bucket/")
                        .unwrap();
                    reads.push(key.to_owned());
                    let (status, body) = match objects.get(key) {
                        Some(bytes) => (200, bytes.as_slice()),
                        None => (404, b"<Error><Code>NoSuchKey</Code></Error>".as_slice()),
                    };
                    let header = format!(
                        "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(header.as_bytes()).await.unwrap();
                    stream.write_all(body).await.unwrap();
                    stream.shutdown().await.unwrap();
                })
                .await
                .unwrap();
            }
        });
        let config = aws_sdk_s3::Config::builder()
            .behavior_version(aws_config::BehaviorVersion::latest())
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "fixture",
                "fixture-secret",
                None,
                None,
                "fixture",
            ))
            .retry_config(aws_sdk_s3::config::retry::RetryConfig::standard().with_max_attempts(1))
            .endpoint_url(endpoint)
            .force_path_style(true)
            .build();
        (
            S3ComponentStore::new(aws_sdk_s3::Client::from_conf(config), "bucket".to_owned()),
            finish,
            task,
        )
    }

    #[tokio::test]
    async fn unaccepted_spec_requires_compilation_despite_valid_remote_candidate() {
        use enclave_builder::components::artifact_key;

        let set = test_set();
        let candidate = &set.components()[&Component::Init];
        let index_key = build_key(candidate.spec()).unwrap();
        let blob_key = artifact_key(candidate.files()["init"].sha256(), "init").unwrap();
        let (store, finish, task) = read_fixture(BTreeMap::from([
            (index_key, serde_json::to_vec(candidate).unwrap()),
            (blob_key, b"binary".to_vec()),
        ]))
        .await;

        let reusable = resolve_reusable_build(&store, candidate.spec(), None).await;
        finish.send(()).unwrap();
        let reads = task.await.unwrap();
        assert!(
            reusable.unwrap().is_none(),
            "a self-consistent S3 candidate is not locally accepted compiler output"
        );
        assert!(
            reads.is_empty(),
            "first-use compilation must not consult an untrusted index"
        );
    }

    #[tokio::test]
    async fn accepted_spec_reuses_only_complete_verified_remote_output() {
        use enclave_builder::components::artifact_key;

        let set = test_set();
        let accepted = &set.components()[&Component::Init];
        let index_key = build_key(accepted.spec()).unwrap();
        let blob_key = artifact_key(accepted.files()["init"].sha256(), "init").unwrap();
        for blob_present in [true, false] {
            let mut objects =
                BTreeMap::from([(index_key.clone(), serde_json::to_vec(accepted).unwrap())]);
            if blob_present {
                objects.insert(blob_key.clone(), b"binary".to_vec());
            }
            let (store, finish, task) = read_fixture(objects).await;
            let reusable = resolve_reusable_build(&store, accepted.spec(), Some(accepted)).await;
            finish.send(()).unwrap();
            assert_eq!(task.await.unwrap(), [index_key.clone(), blob_key.clone()]);
            assert_eq!(reusable.unwrap(), blob_present.then(|| accepted.clone()));
        }
    }

    #[test]
    fn cli_print_inputs_requires_no_publication_arguments() {
        let parsed = Arguments::try_parse_from(["prepare-components", "--print-inputs"]);
        assert!(
            parsed.is_ok(),
            "resolved inputs must be available without a bucket, source roots, revision or output lock: {parsed:?}"
        );
        assert!(parsed.unwrap().publication.is_none());
    }

    #[test]
    fn cli_print_inputs_is_exclusive_with_every_publication_option() {
        for (option, value) in [
            ("--bucket", "bucket"),
            ("--framework-source", "/framework"),
            (
                "--framework-commit",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            ("--enclave-source", "/enclave"),
            (
                "--enclave-commit",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            (
                "--bootproof-commit",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            ("--steve-commit", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            (
                "--locksmith-commit",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            ("--output-lock", "/output.json"),
            ("--accepted-lock", "/accepted.json"),
            ("--build-log-dir", "/logs"),
            ("--region", "us-east-1"),
        ] {
            let error =
                Arguments::try_parse_from(["prepare-components", "--print-inputs", option, value])
                    .unwrap_err();
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "{option}"
            );
        }
    }

    #[test]
    fn accepted_locks_merge_identical_history_and_reject_conflicting_spec_outputs() {
        let directory = tempfile::tempdir().unwrap();
        let first = directory.path().join("first.json");
        let second = directory.path().join("second.json");
        let set = test_set();
        std::fs::write(&first, set.canonical_bytes().unwrap()).unwrap();
        std::fs::write(&second, set.canonical_bytes().unwrap()).unwrap();
        let paths = [first, second.clone()];
        assert_eq!(
            load_accepted_locks(&paths).unwrap().len(),
            set.components().len()
        );
        let mut components = set.components().clone();
        let init = &components[&Component::Init];
        let replaced = ComponentArtifact::new(
            init.spec().clone(),
            BTreeMap::from([(
                "init".to_owned(),
                ArtifactFile::from_bytes(b"changed").unwrap(),
            )]),
        )
        .unwrap();
        components.insert(Component::Init, replaced);
        std::fs::write(
            &second,
            ComponentSet::new(components)
                .unwrap()
                .canonical_bytes()
                .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            load_accepted_locks(&paths),
            Err(PrepareError::Invalid {
                reason: "inconsistent accepted outputs for the same build spec",
                ..
            })
        ));
    }

    #[test]
    fn accepted_locks_reject_invalid_missing_and_oversized_inputs() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("lock.json");
        assert!(load_accepted_locks(std::slice::from_ref(&path)).is_err());
        for bytes in [
            b"not json".to_vec(),
            b"{\"schema_version\":99,\"components\":{}}".to_vec(),
            vec![b' '; MAX_MANIFEST_SIZE + 1],
        ] {
            std::fs::write(&path, bytes).unwrap();
            assert!(load_accepted_locks(std::slice::from_ref(&path)).is_err());
        }
    }

    #[test]
    fn historical_rebuild_must_match_accepted_bytes_before_publication() {
        let set = test_set();
        let accepted = &set.components()[&Component::Init];
        let mut files = BTreeMap::from([("init".to_owned(), b"binary".to_vec())]);
        assert_eq!(
            checked_outputs(accepted.spec().clone(), &files, Some(accepted)).unwrap(),
            *accepted
        );
        files.insert("init".to_owned(), b"different".to_vec());
        assert!(checked_outputs(accepted.spec().clone(), &files, Some(accepted)).is_err());
        assert!(checked_outputs(accepted.spec().clone(), &files, None).is_ok());
    }

    #[test]
    fn output_lock_is_validated_and_atomically_replaced_only_on_success() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("selected.json");
        std::fs::write(&path, b"previous").unwrap();
        let set = test_set();
        assert!(write_lock(&path, &set, &sha256(b"wrong")).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"previous");
        let expected = set.canonical_bytes().unwrap();
        write_lock(&path, &set, &sha256(&expected)).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), expected);
        assert!(write_lock(&path.join("missing-parent"), &set, &sha256(&expected)).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), expected);
    }

    #[test]
    fn cli_requires_explicit_roots_and_framework_revision() {
        assert!(Arguments::try_parse_from(["prepare-components"]).is_err());
        assert!(Arguments::try_parse_from(["prepare-components", "--bucket", "bucket"]).is_err());
        let args = Arguments::try_parse_from([
            "prepare-components",
            "--bucket",
            "bucket",
            "--framework-source",
            "/framework",
            "--framework-commit",
            &"a".repeat(40),
            "--enclave-source",
            "/enclave",
            "--output-lock",
            "/output.json",
            "--accepted-lock",
            "/release-a.json",
            "--accepted-lock",
            "/release-b.json",
        ])
        .unwrap()
        .publication
        .unwrap();
        assert_eq!(
            args.accepted_lock,
            [
                PathBuf::from("/release-a.json"),
                PathBuf::from("/release-b.json")
            ]
        );
        for pin in [
            &args.framework_commit,
            &args.enclave_commit,
            &args.bootproof_commit,
            &args.steve_commit,
            &args.locksmith_commit,
        ] {
            validate_commit(pin).unwrap();
        }
    }

    #[test]
    fn docker_invocation_uses_independent_output_stage_and_fixed_architecture() {
        let args = docker_arguments(
            Path::new("/tmp/build/context"),
            Path::new("/tmp/build/output"),
        );
        assert_eq!(
            args,
            [
                "buildx",
                "build",
                "--platform",
                "linux/amd64",
                "--target",
                "output",
                "--output",
                "type=local,dest=/tmp/build/output",
                "--file",
                "/tmp/build/context/Containerfile",
                "/tmp/build/context"
            ]
            .map(std::ffi::OsString::from)
        );
    }

    fn git(root: &Path, args: &[&str]) -> Vec<u8> {
        let output = std::process::Command::new("git")
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "git fixture command failed");
        output.stdout
    }

    fn write_source(root: &Path, path: &str, bytes: &[u8]) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    fn commit_source(root: &Path) -> String {
        git(root, &["add", "."]);
        git(root, &["commit", "-qm", "fixture"]);
        String::from_utf8(git(root, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned()
    }

    fn write_layout(root: &Path, layout: PublisherLayout) {
        match layout {
            PublisherLayout::LegacyPlatform => {}
            PublisherLayout::NestedBuilder => {
                write_source(root, &format!("{BUILDER_PATH}/{LAYOUT_MARKER}"), b"1\n");
            }
            PublisherLayout::StandaloneBuilder => write_source(root, LAYOUT_MARKER, b"1\n"),
        }
        write_source(
            root,
            &format!("{}/Containerfile.eif", layout.template_directory()),
            include_bytes!("../../templates/Containerfile.eif"),
        );
        for component in Component::ALL {
            write_source(
                root,
                &layout.recipe_path(component),
                component.embedded_containerfile().as_bytes(),
            );
        }
        for name in TAP_FILES {
            write_source(
                root,
                &format!("{}/{name}", layout.tap_directory()),
                name.as_bytes(),
            );
        }
    }

    fn layout_repository(layout: PublisherLayout) -> (tempfile::TempDir, String) {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        git(root, &["init", "-q"]);
        git(root, &["config", "user.name", "Fixture"]);
        git(root, &["config", "user.email", "fixture@example.invalid"]);
        write_layout(root, layout);
        let commit = commit_source(root);
        (directory, commit)
    }

    #[test]
    fn publisher_layouts_preserve_selected_bytes_specs_and_rendering() {
        let mut reference = None;
        for layout in [
            PublisherLayout::LegacyPlatform,
            PublisherLayout::NestedBuilder,
            PublisherLayout::StandaloneBuilder,
        ] {
            let (repository, commit) = layout_repository(layout);
            let context = tempfile::tempdir().unwrap();
            assert_eq!(
                publisher_layout(repository.path(), &commit).unwrap(),
                layout
            );
            let (template, recipes) =
                snapshot_framework(repository.path(), &commit, context.path()).unwrap();
            assert_eq!(
                template.as_bytes(),
                include_bytes!("../../templates/Containerfile.eif")
            );
            write_source(context.path(), "enclave/input", b"enclave fixture");
            let mut identities = Vec::new();
            for component in Component::ALL {
                let selected = recipes.get(&component).map(String::as_str);
                let source = recipe::source_subdir(&template, component)
                    .map(|path| context.path().join(path));
                let spec = ComponentSpec::from_inputs(
                    component,
                    &"a".repeat(40),
                    &template,
                    source.as_deref(),
                    selected,
                )
                .unwrap();
                let rendered =
                    recipe::render_component(&template, component, spec.source_commit(), selected)
                        .unwrap();
                identities.push((spec, rendered));
            }
            let tap = recipe::source_subdir(&template, Component::TapFramer).unwrap();
            for name in TAP_FILES {
                let path = context.path().join(tap).join(name);
                assert_eq!(std::fs::read(&path).unwrap(), name.as_bytes());
                assert_eq!(
                    std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                    0o644
                );
            }
            if let Some(reference) = &reference {
                assert_eq!(&identities, reference);
            } else {
                reference = Some(identities);
            }
        }
    }

    #[test]
    fn historical_inline_template_and_tap_context_path_remain_supported() {
        let (repository, _) = layout_repository(PublisherLayout::LegacyPlatform);
        let template = b"FROM scratch AS tap-framer-builder\nCOPY components/tap-framer/ /src/\n";
        write_source(
            repository.path(),
            "src/enclave-builder/templates/Containerfile.eif",
            template,
        );
        std::fs::remove_dir_all(repository.path().join("containerfiles")).unwrap();
        let commit = commit_source(repository.path());
        let context = tempfile::tempdir().unwrap();
        let (selected, recipes) =
            snapshot_framework(repository.path(), &commit, context.path()).unwrap();
        assert_eq!(selected.as_bytes(), template);
        assert!(recipes.is_empty());
        assert_eq!(
            std::fs::read(context.path().join("components/tap-framer/src/main.rs")).unwrap(),
            b"src/main.rs"
        );
    }

    #[test]
    fn publisher_layout_selection_ignores_worktree_markers_but_clean_check_rejects_them() {
        for layout in [
            PublisherLayout::LegacyPlatform,
            PublisherLayout::NestedBuilder,
            PublisherLayout::StandaloneBuilder,
        ] {
            let (repository, commit) = layout_repository(layout);
            let root = repository.path();
            let marker = match layout {
                PublisherLayout::LegacyPlatform | PublisherLayout::NestedBuilder => {
                    format!("{BUILDER_PATH}/{LAYOUT_MARKER}")
                }
                PublisherLayout::StandaloneBuilder => LAYOUT_MARKER.to_owned(),
            };
            write_source(root, &marker, b"corrupt worktree marker");
            assert_eq!(publisher_layout(root, &commit).unwrap(), layout);
            let context = tempfile::tempdir().unwrap();
            assert!(snapshot_framework(root, &commit, context.path()).is_err());
        }
    }

    #[test]
    fn publisher_layout_is_selected_from_pin_even_when_head_has_a_new_layout() {
        let (repository, legacy_commit) = layout_repository(PublisherLayout::LegacyPlatform);
        write_layout(repository.path(), PublisherLayout::NestedBuilder);
        let modern_commit = commit_source(repository.path());
        assert_eq!(
            publisher_layout(repository.path(), &legacy_commit).unwrap(),
            PublisherLayout::LegacyPlatform
        );
        assert_eq!(
            publisher_layout(repository.path(), &modern_commit).unwrap(),
            PublisherLayout::NestedBuilder
        );
        let context = tempfile::tempdir().unwrap();
        assert!(
            snapshot_framework(repository.path(), &legacy_commit, context.path()).is_err(),
            "the existing exact-HEAD requirement must remain enforced"
        );
    }

    #[test]
    fn publisher_clean_check_covers_selected_templates_recipes_and_tap() {
        for layout in [
            PublisherLayout::LegacyPlatform,
            PublisherLayout::NestedBuilder,
            PublisherLayout::StandaloneBuilder,
        ] {
            let (repository, commit) = layout_repository(layout);
            let root = repository.path();
            for path in [
                format!("{}/Containerfile.eif", layout.template_directory()),
                layout.recipe_path(Component::Init),
                format!("{}/src/main.rs", layout.tap_directory()),
            ] {
                let original = std::fs::read(root.join(&path)).unwrap();
                write_source(root, &path, b"dirty");
                let context = tempfile::tempdir().unwrap();
                assert!(
                    snapshot_framework(root, &commit, context.path()).is_err(),
                    "{layout:?}: {path}"
                );
                write_source(root, &path, &original);
            }
            write_source(root, "unrelated", b"allowed");
            let context = tempfile::tempdir().unwrap();
            snapshot_framework(root, &commit, context.path()).unwrap();
        }
    }

    #[test]
    fn modern_missing_or_corrupt_inputs_never_fall_back_to_legacy() {
        for layout in [
            PublisherLayout::NestedBuilder,
            PublisherLayout::StandaloneBuilder,
        ] {
            for input in ["template", "recipe", "tap"] {
                for corrupt in [false, true] {
                    let (repository, _) = layout_repository(layout);
                    let root = repository.path();
                    write_layout(root, PublisherLayout::LegacyPlatform);
                    let path = match input {
                        "template" => format!("{}/Containerfile.eif", layout.template_directory()),
                        "recipe" => layout.recipe_path(Component::Init),
                        "tap" => format!("{}/src/main.rs", layout.tap_directory()),
                        _ => unreachable!(),
                    };
                    if corrupt {
                        if input == "tap" {
                            std::fs::remove_file(root.join(&path)).unwrap();
                            std::fs::create_dir(root.join(&path)).unwrap();
                            write_source(root, &format!("{path}/child"), b"not a blob");
                        } else {
                            write_source(root, &path, b"\xff");
                        }
                    } else {
                        std::fs::remove_file(root.join(&path)).unwrap();
                    }
                    let commit = commit_source(root);
                    assert_eq!(publisher_layout(root, &commit).unwrap(), layout);
                    let context = tempfile::tempdir().unwrap();
                    assert!(
                        snapshot_framework(root, &commit, context.path()).is_err(),
                        "{layout:?}: {input}, corrupt={corrupt}"
                    );
                }
            }
        }
    }

    #[test]
    fn publisher_markers_fail_closed_for_content_type_and_ambiguity() {
        for layout in [
            PublisherLayout::NestedBuilder,
            PublisherLayout::StandaloneBuilder,
        ] {
            for kind in [
                "empty",
                "version",
                "no-newline",
                "directory",
                "symlink",
                "ambiguous",
            ] {
                let (repository, _) = layout_repository(layout);
                let root = repository.path();
                let marker = match layout {
                    PublisherLayout::NestedBuilder => format!("{BUILDER_PATH}/{LAYOUT_MARKER}"),
                    PublisherLayout::StandaloneBuilder => LAYOUT_MARKER.to_owned(),
                    PublisherLayout::LegacyPlatform => unreachable!(),
                };
                std::fs::remove_file(root.join(&marker)).unwrap();
                match kind {
                    "empty" => write_source(root, &marker, b""),
                    "version" => write_source(root, &marker, b"2\n"),
                    "no-newline" => write_source(root, &marker, b"1"),
                    "directory" => write_source(root, &format!("{marker}/child"), b"1\n"),
                    "symlink" => std::os::unix::fs::symlink("target", root.join(&marker)).unwrap(),
                    "ambiguous" => {
                        write_source(root, LAYOUT_MARKER, b"1\n");
                        write_source(root, &format!("{BUILDER_PATH}/{LAYOUT_MARKER}"), b"1\n");
                    }
                    _ => unreachable!(),
                }
                let commit = commit_source(root);
                assert!(
                    publisher_layout(root, &commit).is_err(),
                    "{layout:?}: {kind}"
                );
            }
        }
    }

    #[test]
    fn source_roots_require_exact_head_and_clean_relevant_paths() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        git(root, &["init", "-q"]);
        git(root, &["config", "user.name", "Fixture"]);
        git(root, &["config", "user.email", "fixture@example.invalid"]);
        std::fs::write(root.join("input"), b"original").unwrap();
        std::fs::write(root.join("unrelated"), b"original").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-qm", "fixture"]);
        let commit = String::from_utf8(git(root, &["rev-parse", "HEAD"])).unwrap();
        let commit = commit.trim();
        validate_checkout(root, commit, &["input"]).unwrap();
        assert!(validate_checkout(root, &"0".repeat(40), &["input"]).is_err());
        std::fs::write(root.join("unrelated"), b"changed").unwrap();
        validate_checkout(root, commit, &["input"]).unwrap();
        std::fs::write(root.join("input"), b"changed").unwrap();
        assert!(validate_checkout(root, commit, &["input"]).is_err());
    }
}
