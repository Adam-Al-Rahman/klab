//! Encrypted copies of everything that cannot be made again: the databases, the
//! files and the keys. The cluster itself is not in them, because `klab up`
//! makes it from `klab.yaml`.
//!
//! restic stores them. Each part of a backup is a restic snapshot with the tag
//! `run-TIME`. The one with the keys comes last and carries the tag `complete`,
//! so a backup that stopped halfway is never offered.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufRead, BufReader, ErrorKind, IsTerminal, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    app::{confirm_or_require_yes, target_from_host},
    builds,
    cli::{BackupArgs, RestoreArgs},
    commands::{existing, targets, Paths},
    config::ClusterFile,
    kubectl::Kubectl,
    operation_lock::ClusterOperationLock,
    platform::Platform,
    power,
    secrets::Store,
    ssh::{script_command, SshTarget},
    tooling,
};

const COMPLETE: &str = "complete";
/// What was replaced by a restore. Never chosen unless asked for by name.
const REPLACED: &str = "before-restore";
/// On everything that a restore has stopped: how many copies it had.
const COPIES: &str = "klab.io/copies-before-restore";
/// The name of the password in the keys of the platform.
pub const PASSWORD: &str = "backup";
const NEW: &str = "klab_new_";
const OLD: &str = "klab_old_";
/// Never filled by a restore, so that the machine keeps working.
const SPARE: u64 = 2 << 30;
/// The volumes with files, by namespace, and what need not be copied.
const FILES: [(&str, &str, &str); 2] = [
    (
        "forgejo",
        "gitea-shared-storage",
        "--exclude=./forgejo.db* --exclude=./tmp --exclude=./indexers",
    ),
    ("rustfs", "rustfs-data", "--exclude=./.rustfs.sys/tmp"),
];

/// SQLite is never copied while it writes. Forgejo is paused for that moment,
/// less than a second. What was being written is undone when it is opened.
const COPY_FORGEJO: &str = r#"
copy=$(mktemp -d -p "$(dirname "$path")" klab-copy.XXXXXX)
crun=(/usr/local/bin/crun --root /run/crun)
paused=
go_on() {
  for id in $paused; do "${crun[@]}" resume "$id" >&2 || true; done
  paused=
}
trap 'go_on; rm -rf "$copy"' EXIT
for id in $("${crun[@]}" list | awk '$3 == "running" { print $1 }'); do
  about=$("${crun[@]}" state "$id" 2>/dev/null || true)
  if grep -q '"io.kubernetes.container.name" *: *"forgejo"' <<<"$about"; then
    paused="$paused $id"
    "${crun[@]}" pause "$id" >&2
  fi
done
# Without this, a name that changed one day would mean unsafe copies.
if [ -z "$paused" ] && [ "$running" = yes ]; then
  echo 'cannot pause Forgejo to copy its database' >&2
  exit 1
fi
cp -a "$path"/forgejo.db* "$copy"
go_on
mapfile -t names < <(cd "$copy" && ls)
extra=(-C "$copy" "${names[@]}")
"#;

/// The applications may go on writing. A file that changes meanwhile is
/// complete in the next backup; tar says so with the status 1.
const PACK: &str = r#"
status=0
tar --create --numeric-owner --warning=no-file-changed --warning=no-file-removed __EXCLUDE__ -C "$path" . "${extra[@]}" || status=$?
[ "$status" -le 1 ]
"#;

/// Next to the current files, which stay as they are.
const UNPACK: &str = r#"
if [ ! -d "$path" ] && [ -d "$path.klab-old" ]; then mv "$path.klab-old" "$path"; fi
[ -d "$path" ] || { echo "$path does not exist" >&2; exit 1; }
rm -rf "$path.klab-new"
free=$(df --output=avail -B1 "$path" | tail -n 1)
[ "$free" -gt __NEEDED__ ] || { echo "not enough free space: $((__NEEDED__ / 1048576)) MB are needed" >&2; exit 1; }
mkdir "$path.klab-new"
chown --reference="$path" "$path.klab-new"
chmod --reference="$path" "$path.klab-new"
cd "$path.klab-new"
"#;

/// The form in which Valkey starts: one file with everything, and its name.
const UNPACK_CACHE: &str = r#"
mkdir appendonlydir
cat > appendonlydir/appendonly.aof.1.base.rdb
[ "$(head -c 5 appendonlydir/appendonly.aof.1.base.rdb)" = REDIS ]
echo 'file appendonly.aof.1.base.rdb seq 1 type b' > appendonlydir/appendonly.aof.manifest
chown -R 999:1000 appendonlydir
chmod 700 appendonlydir
"#;

const SWAP: &str = r#"
if [ -d "$path.klab-new" ]; then
  rm -rf "$path.klab-old"
  mv "$path" "$path.klab-old"
  mv "$path.klab-new" "$path"
fi
"#;

#[derive(Debug, Clone, Deserialize)]
struct Snapshot {
    id: String,
    short_id: String,
    time: String,
    hostname: String,
    #[serde(default)]
    tags: Vec<String>,
    paths: Vec<String>,
    #[serde(default)]
    summary: Summary,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct Summary {
    #[serde(default)]
    total_bytes_processed: u64,
}

impl Snapshot {
    fn has(&self, tag: &str) -> bool {
        self.tags.iter().any(|own| own == tag)
    }

    fn run(&self) -> Option<&str> {
        self.tags
            .iter()
            .map(String::as_str)
            .find(|tag| tag.starts_with("run-"))
    }

    /// For people: 2027-01-02 17:18
    fn when(&self) -> String {
        self.time
            .chars()
            .take(16)
            .collect::<String>()
            .replace('T', " ")
    }

    /// `(databases, shop)` for the path `/databases/shop`.
    fn part(&self) -> Option<(&str, &str)> {
        self.paths.first()?.strip_prefix('/')?.split_once('/')
    }
}

/// A place with backups, and the login for it.
struct Repository {
    restic: PathBuf,
    place: String,
    password: String,
    settings: BTreeMap<String, String>,
}

impl Repository {
    fn new(place: &str, password: String, secrets: Option<&Path>) -> Result<Self> {
        Ok(Self {
            restic: tooling::ensure_restic()?,
            place: place.to_owned(),
            password,
            settings: match secrets {
                Some(folder) => settings(&folder.join("backup.env"))?,
                None => BTreeMap::new(),
            },
        })
    }

    fn command(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(&self.restic);
        command
            .args(["--quiet", "--retry-lock", "5m", "--repo", &self.place])
            .args(arguments)
            .env_remove("RESTIC_PASSWORD_FILE")
            .env_remove("RESTIC_PASSWORD_COMMAND")
            .env("RESTIC_PASSWORD", &self.password)
            .envs(&self.settings);
        command
    }

    fn read(&self, arguments: &[&str]) -> Result<String> {
        let output = self
            .command(arguments)
            .output()
            .context("starting restic")?;
        if !output.status.success() {
            bail!(
                "restic {}: {}",
                arguments[0],
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// Whether there is one at this place, which this password opens.
    fn exists(&self) -> Result<bool> {
        let mut child = self
            .command(&["cat", "config"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("starting restic")?;
        let errors = child.stderr.take().context("no messages of restic")?;
        let mut messages = Vec::new();
        for line in BufReader::new(errors).lines() {
            let line = line.context("reading what restic says")?;
            // restic would try again for 15 minutes, without a word.
            if line.contains("bucket does not exist") {
                child.kill().context("stopping restic")?;
                child.wait().context("waiting for restic")?;
                return Ok(false);
            }
            if line.contains("retrying after") {
                println!("{} does not answer yet: {line}", self.place);
            }
            messages.push(line);
        }
        match child.wait().context("waiting for restic")?.code() {
            Some(0) => Ok(true),
            Some(10) => Ok(false),
            Some(12) => bail!("the password does not fit the backups in {}", self.place),
            _ => bail!("cannot use {}: {}", self.place, messages.join("\n")),
        }
    }

    fn snapshots(&self, platform: Option<&str>) -> Result<Vec<Snapshot>> {
        let mut arguments = vec!["snapshots", "--json"];
        if let Some(name) = platform {
            arguments.extend(["--host", name]);
        }
        let mut found: Vec<Snapshot> =
            serde_json::from_str(&self.read(&arguments)?).context("reading the list of backups")?;
        found.sort_by_key(|snapshot| {
            // The time zone may change; the number of the run does not.
            snapshot
                .run()
                .and_then(|run| run[4..].parse::<u64>().ok())
                .unwrap_or_default()
        });
        Ok(found)
    }

    /// Store what a command writes. When it fails, nothing is stored.
    fn store(&self, tags: &str, platform: &str, name: &str, source: &Command) -> Result<()> {
        let mut command = self.command(&[
            "backup",
            "--host",
            platform,
            "--tag",
            tags,
            "--stdin-from-command",
            "--stdin-filename",
            name,
            "--",
        ]);
        command.arg(source.get_program()).args(source.get_args());
        for (key, value) in source.get_envs() {
            if let Some(value) = value {
                command.env(key, value);
            }
        }
        finish(command, &format!("the backup of {name}"))
    }

    /// Hand one file of a backup to a command.
    fn hand_over(&self, snapshot: &Snapshot, mut target: Command) -> Result<()> {
        let path = snapshot
            .paths
            .first()
            .context("an empty part of a backup")?;
        let mut source = self
            .command(&["dump", &snapshot.id, path])
            .stdout(Stdio::piped())
            .spawn()
            .context("starting restic")?;
        let output = source.stdout.take().context("no output of restic")?;
        let taken = target
            .stdin(output)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output();
        // The command holds the other end of the pipe no longer.
        drop(target);
        let given = source.wait().context("waiting for restic")?;
        let taken = taken.with_context(|| format!("starting to restore {path}"))?;
        if !taken.status.success() {
            bail!(
                "restoring {path}: {}",
                String::from_utf8_lossy(&taken.stderr).trim()
            );
        }
        if !given.success() {
            bail!("restoring {path}: the backup could not be read completely");
        }
        Ok(())
    }
}

fn finish(mut command: Command, what: &str) -> Result<()> {
    let output = command
        .output()
        .with_context(|| format!("starting: {what}"))?;
    if !output.status.success() {
        bail!(
            "{what} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

/// The login of a storage provider, such as AWS_ACCESS_KEY_ID=...
fn settings(path: &Path) -> Result<BTreeMap<String, String>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            // Never the line itself: it may be a secret.
            let (key, value) = line
                .split_once('=')
                .with_context(|| format!("{}: write each line as NAME=VALUE", path.display()))?;
            Ok((key.trim().to_owned(), value.trim().to_owned()))
        })
        .collect()
}

/// A `klab.yaml` is often public, and a relative folder depends on where klab starts.
pub fn check_place(place: &str) -> Result<()> {
    const SERVICES: [&str; 8] = [
        "s3:", "sftp:", "rest:", "b2:", "azure:", "gs:", "swift:", "rclone:",
    ];
    if !place.starts_with('/') && !SERVICES.iter().any(|service| place.starts_with(service)) {
        bail!("backup.to is a complete path, such as /mnt/backup/klab, or a place restic knows, such as s3:https://HOST/BUCKET or sftp:USER@HOST:/FOLDER");
    }
    let address = place.split_once("://").map(|(_, rest)| rest);
    if address.is_some_and(|rest| {
        rest.split('/')
            .next()
            .is_some_and(|host| host.contains('@'))
    }) {
        bail!("backup.to must not contain a login. Put it into ~/.klab-secrets/NAME/backup.env, as NAME=VALUE");
    }
    Ok(())
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

pub fn backup(file: &Path, args: &BackupArgs) -> Result<()> {
    let platform = Platform::load(file)?;
    let place = &platform
        .backup
        .as_ref()
        .context("klab.yaml does not say where backups go. Add, for example: backup: {to: /mnt/backup/klab}")?
        .to;
    let (paths, cluster) = existing(file)?;
    let mut store = Store::open(&paths.secrets)?;
    if args.list {
        let password = store.known(PASSWORD).context("there is no backup yet")?;
        return list(
            &Repository::new(place, password, Some(&paths.secrets))?,
            &platform.name,
        );
    }
    let _lock = ClusterOperationLock::acquire(&paths.config, "back up")?;
    let kubectl = Kubectl::connect(&paths.config, &cluster)?;
    if !stopped(&kubectl)?.is_empty() {
        bail!(
            "a restore did not finish, so the data is not complete. First run again: klab restore"
        );
    }
    // Saved before anything is encrypted with it.
    let first = store.known(PASSWORD).is_none();
    let password = store.password(PASSWORD)?;
    store.save()?;
    let repository = Repository::new(place, password, Some(&paths.secrets))?;
    if !repository.exists()? {
        if last(&paths)?.is_some_and(|(_, known)| known == *place) {
            bail!("{place} has no backups any more. Is the disk connected? To begin again there, delete {}", last_file(&paths).display());
        }
        repository.read(&["init"])?;
        println!("Backups go to {place}, encrypted.");
    }
    let id = save(
        &repository,
        &platform,
        &paths,
        &cluster,
        &kubectl,
        file,
        COMPLETE,
    )?;
    forget(&repository, &platform.name)?;
    fs::write(last_file(&paths), format!("{}\n{place}\n", now()?))?;
    println!("Backup {id} is complete.");
    if first {
        println!(
            "\nWrite down the password of your backups, and keep it outside this computer. Without it nobody can read them, you neither. It is the line `{PASSWORD}:` in {}",
            paths.secrets.join("passwords.yaml").display()
        );
    }
    Ok(())
}

fn last_file(paths: &Paths) -> PathBuf {
    paths.config.with_file_name("last-backup")
}

/// When and where the last complete backup went.
fn last(paths: &Paths) -> Result<Option<(u64, String)>> {
    let text = match fs::read_to_string(last_file(paths)) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("reading when the last backup was"),
    };
    let (time, place) = text.trim().split_once('\n').unwrap_or((text.trim(), ""));
    Ok(Some((time.parse().unwrap_or_default(), place.to_owned())))
}

/// One line for `klab status`.
pub fn age(paths: &Paths, platform: &Platform) -> Result<String> {
    if platform.backup.is_none() {
        return Ok("Backups: off. Add `backup` to klab.yaml.".into());
    }
    let Some((time, _)) = last(paths)? else {
        return Ok("Backups: none yet. Make one with: klab backup".into());
    };
    Ok(describe_age(now()?.saturating_sub(time) / 3600))
}

fn describe_age(hours: u64) -> String {
    match hours {
        0 => "Last backup: less than an hour ago.".into(),
        1..=48 => format!("Last backup: {hours} hours ago."),
        _ => format!(
            "Last backup: {} DAYS ago. Make one with: klab backup",
            hours / 24
        ),
    }
}

fn list(repository: &Repository, platform: &str) -> Result<()> {
    let found = repository.snapshots(Some(platform))?;
    println!("{:<10} {:<17} {:>9}  CONTENT", "BACKUP", "TIME", "SIZE");
    for end in found
        .iter()
        .filter(|one| one.has(COMPLETE) || one.has(REPLACED))
    {
        let parts = parts(&found, end);
        let size: u64 = parts
            .iter()
            .map(|part| part.summary.total_bytes_processed)
            .sum();
        let names: Vec<String> = parts
            .iter()
            .filter_map(|part| part.part())
            .map(|(kind, name)| format!("{kind}/{name}"))
            .collect();
        println!(
            "{:<10} {:<17} {:>6} MB  {}{}",
            end.short_id,
            end.when(),
            size.div_ceil(1 << 20),
            names.join(" "),
            if end.has(REPLACED) {
                " (replaced by a restore)"
            } else {
                ""
            }
        );
    }
    Ok(())
}

/// What belongs to a backup, without its keys.
fn parts<'a>(all: &'a [Snapshot], end: &Snapshot) -> Vec<&'a Snapshot> {
    all.iter()
        .filter(|one| one.run().is_some() && one.run() == end.run() && one.id != end.id)
        .collect()
}

/// Seven days, four weeks and six months. Then also what belongs to nothing,
/// such as the parts of a backup that stopped halfway.
fn forget(repository: &Repository, platform: &str) -> Result<()> {
    for (tag, keep) in [
        (
            COMPLETE,
            &[
                "--keep-last=4",
                "--keep-daily=7",
                "--keep-weekly=4",
                "--keep-monthly=6",
            ][..],
        ),
        (REPLACED, &["--keep-last=2"][..]),
    ] {
        let mut arguments = vec![
            "forget",
            "--host",
            platform,
            "--tag",
            tag,
            "--group-by",
            "host",
        ];
        arguments.extend(keep);
        repository.read(&arguments)?;
    }
    let left = repository.snapshots(Some(platform))?;
    let useless = without_end(&left);
    if !useless.is_empty() {
        repository.read(&[&["forget"][..], &useless].concat())?;
    }
    repository.read(&["prune"])?;
    Ok(())
}

fn without_end(all: &[Snapshot]) -> Vec<&str> {
    let ended: BTreeSet<&str> = all
        .iter()
        .filter(|one| one.has(COMPLETE) || one.has(REPLACED))
        .filter_map(Snapshot::run)
        .collect();
    all.iter()
        .filter(|one| one.run().is_some_and(|run| !ended.contains(run)))
        .map(|one| one.id.as_str())
        .collect()
}

/// One backup, from the first database to the keys. Returns its name.
fn save(
    repository: &Repository,
    platform: &Platform,
    paths: &Paths,
    cluster: &ClusterFile,
    kubectl: &Kubectl,
    file: &Path,
    tag: &str,
) -> Result<String> {
    let run = format!("run-{}", now()?);
    let name = &platform.name;
    // The databases first: they must never mention a file that the backup lacks.
    if platform.services.enabled().any(|name| name == "postgres") {
        let postgres = Postgres::find(kubectl)?;
        for database in postgres.databases()? {
            // What a restore has replaced, when klab was stopped just before removing it.
            if database.starts_with(OLD) {
                continue;
            }
            if database.contains('/') || database.len() > 50 {
                bail!("the database {database:?} has a name that klab cannot back up");
            }
            if database.starts_with(NEW) {
                continue;
            }
            println!("  database {database}");
            // restic compresses, and finds what did not change only in plain data.
            let dump = postgres.run(&["pg_dump", "--format=custom", "--compress=0", &database]);
            repository.store(&run, name, &format!("databases/{database}"), &dump)?;
        }
    }
    for namespace in caches(kubectl)? {
        println!("  cache of {namespace}");
        let copy = kubectl.command(&[
            "-n",
            &namespace,
            "exec",
            "valkey-0",
            "-c",
            "valkey",
            "--",
            "sh",
            "-ec",
            "copy=/data/klab-copy.rdb; trap 'rm -f $copy' EXIT; REDISCLI_AUTH=\"$VALKEY_PASSWORD\" valkey-cli --rdb $copy >/dev/null 2>&1; cat $copy",
        ]);
        repository.store(&run, name, &format!("caches/{namespace}"), &copy)?;
    }
    let volumes = volumes(kubectl, cluster)?;
    for (namespace, claim, exclude) in FILES {
        let Some(volume) = volumes.get(&format!("{namespace}/{claim}")) else {
            continue;
        };
        println!("  files of {namespace}");
        let before = if namespace == "forgejo" {
            let pods = kubectl.items_in("forgejo", "pods")?;
            let running = pods.iter().any(|pod| pod["status"]["phase"] == "Running");
            format!(
                "running={}\n{COPY_FORGEJO}",
                if running { "yes" } else { "no" }
            )
        } else {
            "extra=()\n".to_owned()
        };
        let script = format!("{before}{}", PACK.replace("__EXCLUDE__", exclude));
        let pack = volume.script(&script)?;
        repository.store(&run, name, &format!("files/{namespace}"), &pack)?;
    }
    println!("  klab.yaml and the keys");
    let secrets = paths.secrets.canonicalize()?;
    let file = file.canonicalize()?;
    let tags = format!("{run},{tag}");
    let text = |path: &Path| {
        Ok(path
            .to_str()
            .context("the path is not valid text")?
            .to_owned())
    };
    let (secrets, file): (Result<String>, Result<String>) = (text(&secrets), text(&file));
    finish(
        repository.command(&["backup", "--host", name, "--tag", &tags, &secrets?, &file?]),
        "the backup of the keys",
    )?;
    let all = repository.snapshots(Some(name))?;
    let end = all
        .iter()
        .find(|one| one.has(&run) && one.has(tag))
        .context("the backup that was just made is not there")?;
    Ok(end.short_id.clone())
}

/// The PostgreSQL that can be written to.
struct Postgres<'a> {
    kubectl: &'a Kubectl,
    pod: String,
}

impl<'a> Postgres<'a> {
    fn find(kubectl: &'a Kubectl) -> Result<Self> {
        let clusters = kubectl.items_in("postgres", "clusters.postgresql.cnpg.io")?;
        let pod = clusters
            .first()
            .and_then(|cluster| cluster["status"]["currentPrimary"].as_str())
            .context("PostgreSQL does not run")?
            .to_owned();
        Ok(Self { kubectl, pod })
    }

    fn run(&self, command: &[&str]) -> Command {
        let arguments = [
            "-n", "postgres", "exec", "-i", &self.pod, "-c", "postgres", "--",
        ];
        self.kubectl.command(&[&arguments[..], command].concat())
    }

    /// Run statements one by one, and stop at the first error.
    fn sql(&self, database: &str, text: &str) -> Result<String> {
        let mut child = self
            .run(&["psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-d", database])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("starting kubectl")?;
        let sent = child
            .stdin
            .take()
            .context("no input for kubectl")?
            .write_all(text.as_bytes());
        let output = child.wait_with_output().context("waiting for kubectl")?;
        if !output.status.success() {
            bail!(
                "PostgreSQL: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        sent.context("talking to PostgreSQL")?;
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    fn databases(&self) -> Result<Vec<String>> {
        let names = self.sql(
            "postgres",
            "select datname from pg_database where not datistemplate and datname <> 'postgres' order by 1",
        )?;
        Ok(names.lines().map(str::to_owned).collect())
    }

    /// After a restore that stopped halfway, every database gets its own name back.
    fn repair(&self, name: &str) -> Result<()> {
        let names = self.databases()?;
        let has = |wanted: &str| names.iter().any(|name| name == wanted);
        let old = format!("{OLD}{name}");
        if !has(name) && has(&old) {
            self.sql(
                "postgres",
                &format!("alter database {} rename to {};", quote(&old), quote(name)),
            )?;
        }
        if has(name) || has(&old) {
            self.sql(
                "postgres",
                &format!(
                    "alter database {} with allow_connections true;",
                    quote(name)
                ),
            )?;
        }
        Ok(())
    }

    /// Load a dump next to the current database. Returns the number of tables.
    fn load(&self, repository: &Repository, part: &Snapshot, name: &str) -> Result<String> {
        let new = format!("{NEW}{name}");
        let owner = self.sql(
            "postgres",
            &format!(
                "select pg_get_userbyid(datdba) from pg_database where datname = {};",
                literal(name)
            ),
        )?;
        self.sql(
            "postgres",
            &format!(
                "drop database if exists {} with (force);\ncreate database {} owner {} template template0;",
                quote(&new), quote(&new), quote(&owner)
            ),
        )?;
        repository.hand_over(
            part,
            self.run(&["pg_restore", "--exit-on-error", "-d", &new]),
        )?;
        self.sql(
            &new,
            "analyze;\nselect count(*) from pg_tables where schemaname not in ('pg_catalog', 'information_schema');",
        )
    }

    fn swap(&self, name: &str) -> Result<()> {
        let (new, old) = (
            quote(&format!("{NEW}{name}")),
            quote(&format!("{OLD}{name}")),
        );
        let (text, name) = (literal(name), quote(name));
        self.sql(
            "postgres",
            &format!(
                "drop database if exists {old} with (force);
alter database {name} with allow_connections false;
select pg_terminate_backend(pid, 5000) from pg_stat_activity where datname = {text};
alter database {name} rename to {old};
alter database {new} rename to {name};"
            ),
        )?;
        Ok(())
    }

    fn drop(&self, start: &str, name: &str) -> Result<()> {
        let name = quote(&format!("{start}{name}"));
        self.sql(
            "postgres",
            &format!("drop database if exists {name} with (force);"),
        )?;
        Ok(())
    }
}

fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn literal(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// The namespaces with a Valkey.
fn caches(kubectl: &Kubectl) -> Result<Vec<String>> {
    Ok(kubectl
        .items("statefulsets")?
        .iter()
        .filter(|set| set["metadata"]["name"] == "valkey")
        .filter_map(|set| set["metadata"]["namespace"].as_str())
        .map(str::to_owned)
        .collect())
}

/// A folder on one of the machines.
struct Volume {
    machine: SshTarget,
    path: String,
}

impl Volume {
    fn script(&self, script: &str) -> Result<Command> {
        script_command(
            &self.machine,
            &format!(
                "set -euo pipefail\numask 077\npath='{}'\n{script}",
                self.path
            ),
        )
    }

    fn run(&self, script: &str) -> Result<()> {
        finish(self.script(script)?, &format!("a change of {}", self.path))
    }
}

/// By namespace and claim, such as `rustfs/rustfs-data`.
fn volumes(kubectl: &Kubectl, cluster: &ClusterFile) -> Result<BTreeMap<String, Volume>> {
    let mut found = BTreeMap::new();
    for volume in kubectl.items("persistentvolumes")? {
        let Some((claim, path, node)) = place_of(&volume) else {
            continue;
        };
        let host = cluster
            .hosts
            .iter()
            .find(|host| host.hostname.as_deref() == Some(node))
            .with_context(|| {
                format!("klab does not know the machine {node}, which has the data of {claim}")
            })?;
        found.insert(
            claim,
            Volume {
                machine: target_from_host(host)?,
                path: path.to_owned(),
            },
        );
    }
    Ok(found)
}

/// The claim, the folder and the machine of a volume in use.
fn place_of(volume: &Value) -> Option<(String, &str, &str)> {
    let claim = &volume["spec"]["claimRef"];
    let path = volume["spec"]["local"]["path"].as_str()?;
    let expected = path.starts_with("/var/openebs/local/")
        && path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/-_".contains(&byte));
    if volume["status"]["phase"] != "Bound" || !expected {
        return None;
    }
    let node = volume["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"][0]
        ["matchExpressions"][0]["values"][0]
        .as_str()?;
    Some((
        format!(
            "{}/{}",
            claim["namespace"].as_str()?,
            claim["name"].as_str()?
        ),
        path,
        node,
    ))
}

pub fn restore(file: &Path, args: &RestoreArgs) -> Result<()> {
    let platform = match file.exists() {
        true => Some(Platform::load(file)?),
        false => None,
    };
    let paths = match &platform {
        Some(platform) => Some(Paths::new(file, &platform.name)?),
        None => None,
    };
    let secrets = paths
        .as_ref()
        .map(|paths| paths.secrets.as_path())
        .filter(|folder| folder.exists());
    let configured = platform.as_ref().and_then(|one| one.backup.as_ref());
    let place = args
        .from
        .as_deref()
        .or(configured.map(|backup| backup.to.as_str()))
        .context("where are the backups? For example: klab restore --from /mnt/backup/klab")?;
    check_place(place)?;
    let repository = Repository::new(place, password(secrets)?, secrets)?;
    if !repository.exists()? {
        bail!("there are no backups in {place}. Is the disk connected?");
    }
    let all = repository.snapshots(platform.as_ref().map(|one| one.name.as_str()))?;
    let end = choose(&all, args.backup.as_deref())?;
    let (Some(platform), Some(_)) = (&platform, secrets) else {
        return bring_back_keys(&repository, end, file);
    };
    check_keys(
        &repository,
        end,
        &Store::open(secrets.expect("checked above"))?,
    )?;
    let (paths, cluster) = existing(file)?;
    replace(
        &repository,
        platform,
        &paths,
        &cluster,
        file,
        &all,
        end,
        args,
    )
}

/// From the keys here, or from the person.
fn password(secrets: Option<&Path>) -> Result<String> {
    if let Some(known) = match secrets {
        Some(folder) => Store::open(folder)?.known(PASSWORD),
        None => None,
    } {
        return Ok(known);
    }
    let answer = if std::io::stdin().is_terminal() {
        rpassword::prompt_password("Password of the backups (not shown): ")?
    } else {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        line
    };
    let answer = answer.trim();
    if answer.is_empty() {
        bail!("the password is empty");
    }
    Ok(answer.to_owned())
}

fn choose<'a>(all: &'a [Snapshot], wanted: Option<&str>) -> Result<&'a Snapshot> {
    let mut ends = all
        .iter()
        .filter(|one| one.has(COMPLETE) || one.has(REPLACED));
    match wanted {
        Some(id) => ends
            .find(|one| id.len() >= 6 && one.id.starts_with(id))
            .with_context(|| {
                format!("there is no complete backup {id:?}. See: klab backup --list")
            }),
        None => ends
            .rfind(|one| one.has(COMPLETE))
            .context("there is no complete backup of this platform there"),
    }
}

/// The folder with the keys, and klab.yaml, as the backup has them.
fn places_in(end: &Snapshot) -> Result<(&str, &str)> {
    let (keys, files): (Vec<&str>, Vec<&str>) = end
        .paths
        .iter()
        .map(String::as_str)
        .partition(|path| path.contains("/.klab-secrets/"));
    match (keys[..].first(), files[..].first()) {
        (Some(keys), Some(file)) => Ok((keys, file)),
        _ => bail!("this backup has no keys"),
    }
}

/// On a new computer, before there is a platform.
fn bring_back_keys(repository: &Repository, end: &Snapshot, file: &Path) -> Result<()> {
    let (keys, description) = places_in(end)?;
    println!(
        "Backup {} of {}, from {}",
        end.short_id,
        end.hostname,
        end.when()
    );
    let text = repository.read(&["dump", &end.id, description])?;
    if !file.exists() {
        Platform::parse(&text).context("the klab.yaml in the backup")?;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(file)
            .and_then(|mut new| new.write_all(text.as_bytes()))
            .with_context(|| format!("creating {}", file.display()))?;
        println!("Created {}", file.display());
    }
    let name = Platform::load(file)?.name;
    if name != end.hostname {
        bail!(
            "{} describes the platform {name}, and the backup is of {}",
            file.display(),
            end.hostname
        );
    }
    let folder = Paths::new(file, &name)?.secrets;
    if !folder.exists() {
        // Complete or not at all.
        let new = folder.with_extension("new");
        let _ = fs::remove_dir_all(&new);
        let source = format!("{}:{keys}", end.id);
        repository.read(&[
            "restore",
            &source,
            "--target",
            new.to_str().context("the path is not valid text")?,
        ])?;
        fs::rename(&new, &folder).with_context(|| format!("creating {}", folder.display()))?;
        println!("Created {}", folder.display());
    }
    let platform = Platform::load(file)?;
    println!("\nNext:\n  1. In {}, put the machines of today under `nodes`, and check `backup`.\n  2. klab up\n  3. klab restore", file.display());
    if let Some(ca) = platform
        .certificates
        .as_ref()
        .and_then(|own| own.ca.as_ref())
    {
        println!(
            "Before 2, also put back {}, the certificate of your own authority.",
            ca.display()
        );
    }
    let apps: Vec<String> = platform
        .apps_from_registry()
        .map(|name| format!("app-{name}"))
        .collect();
    if !apps.is_empty() {
        println!("The images of {} are in the backup too. When `klab up` waits only for that, stop it with Ctrl+C, go on with 3, and run `klab up` once more.", apps.join(", "));
    }
    Ok(())
}

/// Infisical and the logins of the services only work with the keys they were
/// made with.
fn check_keys(repository: &Repository, end: &Snapshot, here: &Store) -> Result<()> {
    let (keys, _) = places_in(end)?;
    let text = repository.read(&["dump", &end.id, &format!("{keys}/passwords.yaml")])?;
    let there: BTreeMap<String, String> = serde_yaml::from_str(&text)
        .ok()
        .context("the keys in the backup are damaged")?;
    let other: Vec<&str> = there
        .iter()
        // These belong to you: `klab secrets set` may have changed them since.
        .filter(|(name, _)| !name.starts_with("app/"))
        .filter(|(name, value)| here.known(name).is_some_and(|own| own != **value))
        .map(|(name, _)| name.as_str())
        .collect();
    if !other.is_empty() {
        bail!("this platform was made with other keys than the backup ({}). To restore it on new machines, begin in an empty folder, without ~/.klab-secrets/{}, with: klab restore --from PLACE", other.join(", "), end.hostname);
    }
    Ok(())
}

/// What a backup can bring back here.
struct Plan<'a> {
    databases: Vec<(&'a str, &'a Snapshot)>,
    /// The volume, and the script that fills it.
    files: Vec<(&'a Volume, &'a str, &'a Snapshot)>,
}

#[allow(clippy::too_many_arguments)]
fn replace(
    repository: &Repository,
    platform: &Platform,
    paths: &Paths,
    cluster: &ClusterFile,
    file: &Path,
    all: &[Snapshot],
    end: &Snapshot,
    args: &RestoreArgs,
) -> Result<()> {
    let _lock = ClusterOperationLock::acquire(&paths.config, "restore")?;
    let kubectl = Kubectl::connect(&paths.config, cluster)?;
    println!(
        "Backup {} of {}, from {}",
        end.short_id,
        end.hostname,
        end.when()
    );
    let again = !stopped(&kubectl)?.is_empty();
    if again && args.check {
        bail!("a restore did not finish. First run again: klab restore");
    }
    if !args.check {
        confirm_or_require_yes(
            args.yes,
            "This replaces the databases, files and caches of this platform by those of the backup. Its applications stop meanwhile.",
        )?;
    }

    let parts = parts(all, end);
    let on: Vec<&str> = platform.services.enabled().collect();
    let postgres = match on.contains(&"postgres") {
        true => Some(Postgres::find(&kubectl)?),
        false => None,
    };
    let volumes = volumes(&kubectl, cluster)?;
    let mut plan = Plan {
        databases: vec![],
        files: vec![],
    };
    for part in parts {
        let Some((kind, name)) = part.part() else {
            continue;
        };
        let known = match (kind, &postgres) {
            ("databases", Some(postgres)) => {
                postgres.repair(name)?;
                let here = postgres.databases()?.iter().any(|own| own == name);
                if here {
                    plan.databases.push((name, part));
                }
                here
            }
            ("files" | "caches", _) => {
                let (claim, script) = match FILES
                    .iter()
                    .find(|(own, ..)| kind == "files" && *own == name)
                {
                    Some((namespace, claim, _)) => (
                        format!("{namespace}/{claim}"),
                        "tar --extract --numeric-owner --preserve-permissions\n",
                    ),
                    None => (format!("{name}/data-valkey-0"), UNPACK_CACHE),
                };
                match volumes.get(&claim) {
                    Some(volume) => {
                        plan.files.push((volume, script, part));
                        true
                    }
                    None => false,
                }
            }
            _ => false,
        };
        if !known {
            println!("  skipped: {kind}/{name}, which klab.yaml does not have");
        }
    }
    if plan.databases.is_empty() && plan.files.is_empty() {
        bail!("the backup has nothing for this platform");
    }

    // What a restore stopped halfway is not worth keeping.
    if !args.check && !args.without_backup && !again {
        println!("\nFirst, a backup of what is replaced...");
        let id = save(repository, platform, paths, cluster, &kubectl, file, REPLACED)
            .context("nothing was changed. When the platform is too broken for a backup, add: --without-backup")?;
        println!("To undo this restore later: klab restore {id}");
    }

    println!("\nLoading the backup next to the current data...");
    let loaded = load(repository, postgres.as_ref(), &plan);
    if args.check || loaded.is_err() {
        clean(postgres.as_ref(), &plan, NEW, "klab-new")?;
        loaded.context("nothing was replaced")?;
        println!("The backup is complete and can be restored. Nothing was changed.");
        return Ok(());
    }

    println!("\nReplacing...");
    let mut buckets = Vec::new();
    let mut rest = || -> Result<()> {
        stop(&kubectl, platform)?;
        for (name, _) in &plan.databases {
            postgres.as_ref().context("PostgreSQL is off")?.swap(name)?;
        }
        for (volume, ..) in &plan.files {
            volume.run(SWAP)?;
        }
        // These make the bucket and the login of each application, also of
        // those that are newer than the backup.
        if on.contains(&"rustfs") {
            buckets = kubectl
                .items_in("rustfs", "jobs")?
                .iter()
                .filter_map(|job| job["metadata"]["name"].as_str())
                .map(str::to_owned)
                .collect();
            kubectl.read(&["-n", "rustfs", "delete", "jobs", "--all", "--wait"])?;
        }
        start(&kubectl, platform)
    };
    rest().with_context(|| {
        format!("the applications are stopped, and the restore is not complete. Solve this, then run again: klab restore {}", end.short_id)
    })?;
    println!("The platform has the data of {}.", end.when());
    clean(postgres.as_ref(), &plan, OLD, "klab-old")?;
    println!("Waiting until everything is ready (up to 10 minutes)...");
    builds_after(&kubectl, platform)?;
    power::wait_until_ready(&kubectl, &targets(cluster)?)?;
    wait_for("the buckets of the applications", 300, || {
        finished(&kubectl, &buckets)
    })?;
    println!("Everything is ready.");
    if paths.pending.exists() {
        println!("The last `klab up` did not finish. Run it again.");
    }
    Ok(())
}

fn load(repository: &Repository, postgres: Option<&Postgres>, plan: &Plan) -> Result<()> {
    if let Some(postgres) = postgres {
        let size: u64 = plan
            .databases
            .iter()
            .map(|(_, part)| part.summary.total_bytes_processed)
            .sum();
        // Indexes are not in a backup, only how to make them.
        let needed = 3 * size + SPARE;
        let script =
            format!("[ \"$(df --output=avail -B1 \"$PGDATA\" | tail -n 1)\" -gt {needed} ]");
        finish(
            postgres.run(&["bash", "-c", &script]),
            "the check of the disk",
        )
        .with_context(|| format!("PostgreSQL needs {} MB of free space", needed >> 20))?;
        for (name, part) in &plan.databases {
            let tables = postgres.load(repository, part, name)?;
            println!("  database {name}: {tables} tables");
        }
    }
    for (volume, script, part) in &plan.files {
        let needed = part.summary.total_bytes_processed + SPARE;
        let prepare = UNPACK.replace("__NEEDED__", &needed.to_string());
        repository.hand_over(part, volume.script(&format!("{prepare}{script}"))?)?;
        println!(
            "  {}: {} MB",
            part.paths[0].trim_start_matches('/'),
            part.summary.total_bytes_processed.div_ceil(1 << 20)
        );
    }
    Ok(())
}

/// Remove the other copy of everything.
fn clean(postgres: Option<&Postgres>, plan: &Plan, start: &str, ending: &str) -> Result<()> {
    for (name, _) in &plan.databases {
        postgres.context("PostgreSQL is off")?.drop(start, name)?;
    }
    for (volume, ..) in &plan.files {
        volume.run(&format!("rm -rf \"$path.{ending}\"\n"))?;
    }
    Ok(())
}

/// Flux goes first, or it would start the others again.
fn with_data(platform: &Platform) -> Vec<String> {
    let services = platform
        .services
        .enabled()
        .filter(|name| ["rustfs", "forgejo", "infisical"].contains(name))
        .map(str::to_owned);
    std::iter::once("flux-system".to_owned())
        .chain(services)
        .chain(platform.apps.keys().map(|name| format!("app-{name}")))
        .collect()
}

/// What a restore has stopped and not started again.
fn stopped(kubectl: &Kubectl) -> Result<Vec<Value>> {
    let mut all = kubectl.items("deployments,statefulsets")?;
    all.retain(|one| one["metadata"]["annotations"][COPIES].is_string());
    Ok(all)
}

fn patch(kubectl: &Kubectl, object: &Value, change: &Value) -> Result<()> {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
    let (namespace, name) = (
        &object["metadata"]["namespace"],
        &object["metadata"]["name"],
    );
    let kind = text(&object["kind"]).to_lowercase();
    kubectl.read(&[
        "-n",
        &text(namespace),
        "patch",
        &kind,
        &text(name),
        "--type=merge",
        "-p",
        &change.to_string(),
    ])?;
    Ok(())
}

fn stop(kubectl: &Kubectl, platform: &Platform) -> Result<()> {
    for namespace in with_data(platform) {
        for one in kubectl.items_in(&namespace, "deployments,statefulsets")? {
            let copies = one["spec"]["replicas"].as_u64().unwrap_or(1);
            if copies > 0 {
                patch(
                    kubectl,
                    &one,
                    &json!({"metadata": {"annotations": {COPIES: copies.to_string()}}, "spec": {"replicas": 0}}),
                )?;
            }
        }
        wait_for(&format!("stopping {namespace}"), 300, || {
            let pods = kubectl.items_in(&namespace, "pods")?;
            Ok(!pods.iter().any(|pod| {
                let owner = &pod["metadata"]["ownerReferences"][0]["kind"];
                (owner == "ReplicaSet" || owner == "StatefulSet")
                    && !matches!(
                        pod["status"]["phase"].as_str(),
                        Some("Succeeded" | "Failed")
                    )
            }))
        })?;
    }
    Ok(())
}

/// In the opposite order: what others need first, and Flux last.
fn start(kubectl: &Kubectl, platform: &Platform) -> Result<()> {
    let mut all = stopped(kubectl)?;
    let order = with_data(platform);
    all.sort_by_key(|one| {
        let namespace = one["metadata"]["namespace"].as_str().unwrap_or_default();
        match order.iter().position(|own| own == namespace) {
            Some(0) | None => usize::MAX,
            Some(place) => place,
        }
    });
    for one in all {
        let copies: u64 = one["metadata"]["annotations"][COPIES]
            .as_str()
            .unwrap_or_default()
            .parse()
            .context("reading how many copies there were")?;
        patch(
            kubectl,
            &one,
            &json!({"metadata": {"annotations": {COPIES: null}}, "spec": {"replicas": copies}}),
        )?;
    }
    Ok(())
}

/// The logins that klab made on Forgejo may be newer than the backup.
fn builds_after(kubectl: &Kubectl, platform: &Platform) -> Result<()> {
    if platform.services.enabled().any(|name| name == "forgejo") {
        kubectl.read(&[
            "-n",
            "forgejo",
            "rollout",
            "status",
            "deployment/forgejo",
            "--timeout=10m",
        ])?;
        builds::log_in(kubectl, platform)?;
    }
    Ok(())
}

/// Whether Flux made these jobs of RustFS again, and they worked.
fn finished(kubectl: &Kubectl, names: &[String]) -> Result<bool> {
    let jobs = kubectl.items_in("rustfs", "jobs")?;
    Ok(names.iter().all(|name| {
        jobs.iter().any(|job| {
            job["metadata"]["name"] == **name && job["status"]["succeeded"].as_u64() > Some(0)
        })
    }))
}

fn wait_for(what: &str, seconds: u64, mut ready: impl FnMut() -> Result<bool>) -> Result<()> {
    let end = Instant::now() + Duration::from_secs(seconds);
    while !ready()? {
        if Instant::now() >= end {
            bail!("{what}: not ready after {seconds} seconds");
        }
        thread::sleep(Duration::from_secs(2));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(id: &str, tags: &[&str], path: &str) -> Snapshot {
        serde_json::from_value(json!({
            "id": format!("{id}00000000"), "short_id": id, "time": "2027-01-02T17:18:24.7+05:30",
            "hostname": "lab", "tags": tags, "paths": [path],
        }))
        .unwrap()
    }

    #[test]
    fn only_complete_backups_are_offered() {
        let all = [
            snapshot("aaaaaa", &["run-1"], "/databases/shop"),
            snapshot("bbbbbb", &["run-1", COMPLETE], "/home/a/.klab-secrets/lab"),
            snapshot("cccccc", &["run-2"], "/databases/shop"),
            snapshot("dddddd", &["run-3", REPLACED], "/home/a/.klab-secrets/lab"),
        ];
        let newest = choose(&all, None).unwrap();
        assert_eq!(newest.short_id, "bbbbbb");
        assert_eq!(newest.when(), "2027-01-02 17:18");
        let parts = parts(&all, newest);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].part(), Some(("databases", "shop")));
        assert_eq!(choose(&all, Some("dddddd")).unwrap().short_id, "dddddd");
        for id in ["aaaaaa", "cccccc", "b", ""] {
            assert!(choose(&all, Some(id)).is_err(), "{id}");
        }
        assert_eq!(without_end(&all), ["cccccc00000000"]);
    }

    #[test]
    fn places_are_complete_and_without_logins() {
        for place in [
            "/mnt/backup/klab",
            "s3:https://s3.example.com/bucket",
            "sftp:me@host:/folder",
            "rest:https://host/a@b",
        ] {
            check_place(place).unwrap();
        }
        for place in [
            "",
            "backup",
            "./backup",
            "~/backup",
            "rest:https://me:secret@host/",
        ] {
            assert!(check_place(place).is_err(), "{place}");
        }
    }

    #[test]
    fn names_cannot_leave_their_quotes() {
        assert_eq!(quote("a\"; drop"), "\"a\"\"; drop\"");
        assert_eq!(literal("it's"), "'it''s'");
    }

    #[test]
    fn only_folders_of_the_storage_system_are_touched() {
        let volume = |path: &str| {
            json!({
                "spec": {
                    "claimRef": {"namespace": "rustfs", "name": "rustfs-data"},
                    "local": {"path": path},
                    "nodeAffinity": {"required": {"nodeSelectorTerms": [
                        {"matchExpressions": [{"key": "kubernetes.io/hostname", "values": ["one"]}]}]}},
                },
                "status": {"phase": "Bound"},
            })
        };
        let good = volume("/var/openebs/local/pvc-1");
        assert_eq!(
            place_of(&good),
            Some((
                "rustfs/rustfs-data".into(),
                "/var/openebs/local/pvc-1",
                "one"
            ))
        );
        for path in [
            "/",
            "/etc",
            "/var/openebs/local/../../etc",
            "/var/openebs/local/a'b",
        ] {
            assert_eq!(place_of(&volume(path)), None, "{path}");
        }
    }

    /// Runs the scripts as they are, in a folder of its own.
    #[test]
    fn files_come_back_as_they_were() {
        use std::os::unix::fs::PermissionsExt;
        let folder = tempfile::tempdir().unwrap();
        let (data, archive) = (folder.path().join("pvc-1"), folder.path().join("archive"));
        let bash = |script: &str, input: Stdio, output: Stdio| {
            let text = format!(
                "set -euo pipefail\numask 077\npath='{}'\n{script}",
                data.display()
            );
            let done = Command::new("bash")
                .args(["-c", &text])
                .stdin(input)
                .stdout(output)
                .output()
                .unwrap();
            assert!(
                done.status.success(),
                "{}",
                String::from_utf8_lossy(&done.stderr)
            );
        };
        fs::create_dir_all(data.join("git/a b")).unwrap();
        fs::create_dir_all(data.join("tmp")).unwrap();
        fs::set_permissions(&data, fs::Permissions::from_mode(0o751)).unwrap();
        for (name, text) in [
            ("git/a b/x", "one"),
            ("forgejo.db", "live"),
            ("tmp/y", "no"),
        ] {
            fs::write(data.join(name), text).unwrap();
        }
        fs::write(folder.path().join("forgejo.db"), "safe").unwrap();
        let before = format!("extra=(-C '{}' forgejo.db)\n", folder.path().display());
        let pack = format!("{before}{}", PACK.replace("__EXCLUDE__", FILES[0].2));
        bash(
            &pack,
            Stdio::null(),
            fs::File::create(&archive).unwrap().into(),
        );

        fs::write(data.join("git/a b/x"), "two").unwrap();
        fs::write(data.join("newer"), "").unwrap();
        let unpack = UNPACK.replace("__NEEDED__", "0");
        let script = format!("{unpack}tar --extract --numeric-owner --preserve-permissions\n");
        bash(
            &script,
            fs::File::open(&archive).unwrap().into(),
            Stdio::null(),
        );
        // Until now nothing is replaced.
        assert_eq!(fs::read_to_string(data.join("git/a b/x")).unwrap(), "two");
        bash(SWAP, Stdio::null(), Stdio::null());
        // Again changes nothing.
        bash(SWAP, Stdio::null(), Stdio::null());
        assert_eq!(fs::read_to_string(data.join("git/a b/x")).unwrap(), "one");
        assert_eq!(fs::read_to_string(data.join("forgejo.db")).unwrap(), "safe");
        assert!(!data.join("newer").exists() && !data.join("tmp").exists());
        assert_eq!(
            fs::metadata(&data).unwrap().permissions().mode() & 0o777,
            0o751
        );

        // Stopped between the two renames: the old files get their name back.
        fs::rename(&data, folder.path().join("pvc-1.klab-old2")).unwrap();
        bash(
            &script,
            fs::File::open(&archive).unwrap().into(),
            Stdio::null(),
        );
    }

    #[test]
    fn an_old_backup_stands_out() {
        assert!(describe_age(0).contains("less than an hour"));
        assert!(describe_age(30).contains("30 hours"));
        assert!(describe_age(73).contains("3 DAYS"));
    }

    #[test]
    fn a_login_file_does_not_appear_in_errors() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("backup.env");
        assert!(settings(&path).unwrap().is_empty());
        fs::write(&path, "# mine\nAWS_ACCESS_KEY_ID = a=b\n\n").unwrap();
        assert_eq!(settings(&path).unwrap()["AWS_ACCESS_KEY_ID"], "a=b");
        fs::write(&path, "hunter2").unwrap();
        assert!(!format!("{:#}", settings(&path).unwrap_err()).contains("hunter2"));
    }
}
