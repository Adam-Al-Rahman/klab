//! Images on Forgejo. What the modules `builds` and `app` need from the
//! machines and from Forgejo itself, which only klab can reach.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

use crate::{
    app::target_from_host,
    config::ClusterFile,
    kubectl::Kubectl,
    platform::Platform,
    services::{namespace, secret, send},
    ssh::run_remote_script,
};

/// The address of the gateway inside the cluster, as in its module.
const GATEWAY: &str = "10.96.0.44";
const JOBS: &str = "forgejo-runner";
const ACCESS: &str = "forgejo-access";

/// Lets every machine fetch images from Forgejo, without a detour through the
/// router. The module of the gateway has the same address.
const REGISTRY: &str = r#"set -euo pipefail
wanted='__LINE__'
if [ "$(grep '# klab$' /etc/hosts || true)" != "$wanted" ]; then
  others=$(grep -v '# klab$' /etc/hosts || true)
  printf '%s\n' "$others" ${wanted:+"$wanted"} > /etc/hosts
fi
rm -f /etc/containers/certs.d/*/klab.crt
if [ -n '__CA__' ]; then
  install -d -m 755 '/etc/containers/certs.d/__DOMAIN__'
  echo '__CA__' | base64 -d > '/etc/containers/certs.d/__DOMAIN__/klab.crt'
fi
"#;

/// Lets build jobs make images without root. Prints whether there is AppArmor.
const PROFILES: &str = r#"set -euo pipefail
install -d -m 755 /var/lib/k0s/kubelet/seccomp
cat > /var/lib/k0s/kubelet/seccomp/image-builds.json <<'KLAB_PROFILE'
__SECCOMP__
KLAB_PROFILE
[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ] || exit 0
target=/etc/apparmor.d/image-builds
cat > "$target" <<'KLAB_PROFILE'
__APPARMOR__
KLAB_PROFILE
# Before version 4, AppArmor does not know these two lines, and does not need them.
if ! apparmor_parser -r "$target" 2>/dev/null; then
  sed -i '/^abi /d; /^  userns,/d' "$target"
  apparmor_parser -r "$target"
fi
echo apparmor
"#;

/// Prepare the machines, and return what the build jobs must know about them.
pub fn prepare(cluster: &ClusterFile, platform: &Platform) -> Result<Vec<Value>> {
    let authority = platform.authority()?;
    let script = registry_script(platform.registry(), &authority);
    for host in &cluster.hosts {
        run_remote_script(&target_from_host(host)?, &script, true)?;
    }
    if !platform.builds() {
        return Ok(Vec::new());
    }
    // Away from the controller, when there is another machine.
    let host = cluster
        .hosts
        .iter()
        .find(|host| host.role == "worker")
        .or_else(|| cluster.hosts.iter().find(|host| host.role != "controller"))
        .context("builds need a machine that runs containers")?;
    let node = host
        .hostname
        .as_deref()
        .context("the machine has no name")?;
    let script = PROFILES
        .replace(
            "__SECCOMP__",
            include_str!("../platform/image-builds.json").trim_end(),
        )
        .replace(
            "__APPARMOR__",
            include_str!("../platform/image-builds.apparmor").trim_end(),
        );
    let answer = run_remote_script(&target_from_host(host)?, &script, true)?;
    let (key, value) = if answer.trim() == "apparmor" {
        (
            "appArmorProfile",
            "{type: Localhost, localhostProfile: image-builds}",
        )
    } else {
        ("runAsGroup", "1000")
    };
    let mut jobs = namespace(JOBS);
    // As in the module: a build needs users of its own.
    jobs["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] = "baseline".into();
    Ok(vec![
        jobs,
        config_map(JOBS, "authority", json!({"ca.crt": authority})),
        config_map(
            "flux-system",
            "builds",
            json!({"NODE": node, "BUILDER_KEY": key, "BUILDER_VALUE": value}),
        ),
    ])
}

fn registry_script(domain: Option<&str>, authority: &str) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let line = domain.map(|domain| format!("{GATEWAY} {domain} # klab"));
    let authority = domain.map(|_| STANDARD.encode(authority));
    REGISTRY
        .replace("__LINE__", &line.unwrap_or_default())
        .replace("__CA__", &authority.unwrap_or_default())
        .replace("__DOMAIN__", domain.unwrap_or_default())
}

fn config_map(namespace: &str, name: &str, data: Value) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": name, "namespace": namespace},
        "data": data,
    })
}

/// Logins for a Forgejo that runs: for the build jobs, and for the machines
/// that fetch images. Each can do one thing. Working ones are kept.
pub fn log_in(kubectl: &Kubectl, platform: &Platform) -> Result<()> {
    let mut secrets = Vec::new();
    if platform.builds() {
        // How many jobs wait, and nothing else.
        let waiting = token(
            kubectl,
            (JOBS, ACCESS, "keda-token"),
            "read:admin",
            "/admin/runners/jobs",
        )?;
        // Can add a runner. Forgejo gives the same one each time.
        let register = forgejo(
            kubectl,
            &["forgejo-cli", "actions", "generate-runner-token"],
        )?;
        secrets.push(secret(
            JOBS,
            ACCESS,
            json!({"keda-token": waiting, "registration-token": register}),
        ));
    }
    let apps: Vec<&str> = platform.apps_from_registry().collect();
    if let (Some(domain), false) = (platform.registry(), apps.is_empty()) {
        let token = token(
            kubectl,
            ("forgejo", "registry-login", "token"),
            "read:package",
            "/packages/platform-admin",
        )?;
        secrets.push(secret("forgejo", "registry-login", json!({"token": token})));
        let login = json!({"auths": {domain: {"username": "platform-admin", "password": token}}});
        for name in apps {
            let mut secret = secret(
                &format!("app-{name}"),
                "registry",
                json!({".dockerconfigjson": login.to_string()}),
            );
            secret["type"] = "kubernetes.io/dockerconfigjson".into();
            secrets.push(secret);
        }
    }
    if secrets.is_empty() {
        return Ok(());
    }
    send(
        kubectl,
        &json!({"apiVersion": "v1", "kind": "List", "items": secrets}),
    )
}

/// The token in this place, or a new one when Forgejo does not accept it,
/// such as after Forgejo was restored from a backup.
fn token(
    kubectl: &Kubectl,
    (namespace, name, key): (&str, &str, &str),
    scope: &str,
    path: &str,
) -> Result<String> {
    let template = format!("go-template={{{{index .data {key:?} | base64decode}}}}");
    let known = kubectl.read(&[
        "-n",
        namespace,
        "get",
        "secret",
        name,
        "--ignore-not-found",
        "-o",
        &template,
    ])?;
    if !known.is_empty() && accepted(kubectl, &known, path)? {
        return Ok(known);
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    forgejo(
        kubectl,
        &[
            "admin",
            "user",
            "generate-access-token",
            "--raw",
            "--username",
            "platform-admin",
            "--scopes",
            scope,
            "--token-name",
            &format!("klab {scope} {now}"),
        ],
    )
}

const EXEC: [&str; 6] = ["-n", "forgejo", "exec", "-i", "deployment/forgejo", "-c"];

fn accepted(kubectl: &Kubectl, token: &str, path: &str) -> Result<bool> {
    let script = format!("read -r token; printf 'Authorization: token %s' \"$token\" | curl -s -o /dev/null -w '%{{http_code}}' -H @- http://localhost:3000/api/v1{path}");
    let arguments = [&EXEC[..], &["forgejo", "--", "sh", "-c", &script]].concat();
    let (worked, answer) = kubectl.send(&arguments, &format!("{token}\n"))?;
    match answer.as_str() {
        "200" => Ok(true),
        "401" | "403" => Ok(false),
        _ => bail!(
            "Forgejo did not say whether a login works: {}",
            if worked { &answer } else { "no connection" }
        ),
    }
}

/// Run a command of Forgejo that prints one line, which is secret.
fn forgejo(kubectl: &Kubectl, command: &[&str]) -> Result<String> {
    let arguments = [&EXEC[..], &["forgejo", "--", "forgejo"], command].concat();
    let answer = kubectl.read(&arguments)?.trim().to_owned();
    if !is_login(&answer) {
        bail!(
            "Forgejo did not give a login with: forgejo {}",
            command.join(" ")
        );
    }
    Ok(answer)
}

/// One word, and not a message. Some contain - and _.
fn is_login(answer: &str) -> bool {
    answer.len() >= 20
        && answer
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_a_login_from_a_message() {
        assert!(is_login("dGhpcyBpcyBub3Qg-YSByZWFsIGxvZ2lu_IGF0IGFsb"));
        assert!(is_login(&"0a".repeat(20)));
        for answer in [
            "",
            "short",
            "Command error: the server is down",
            "first\nsecond-line-of-it",
        ] {
            assert!(!is_login(answer), "{answer}");
        }
    }

    #[test]
    fn machines_know_the_registry_only_while_there_is_one() {
        let with = registry_script(Some("git.example.com"), "");
        assert!(with.contains("wanted='10.96.0.44 git.example.com # klab'"));
        assert!(with.contains("if [ -n '' ]"));
        let private = registry_script(Some("git.example.com"), "it's a certificate");
        assert!(!private.contains("it's"));
        let without = registry_script(None, "ignored");
        assert!(without.contains("wanted=''") && without.contains("if [ -n '' ]"));
        assert!(!without.contains("__"));
    }

    #[test]
    fn the_profiles_fit_into_the_script() {
        for text in [
            include_str!("../platform/image-builds.json"),
            include_str!("../platform/image-builds.apparmor"),
        ] {
            assert!(!text.contains("KLAB_PROFILE"));
        }
    }
}
