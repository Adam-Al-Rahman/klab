//! The applications of `klab.yaml`. The module `app` describes what each one
//! gets; klab gives it the settings below, and the passwords.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    kubectl::Kubectl,
    platform::Platform,
    secrets::Store,
    services::{kustomization, namespace, secret},
};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct App {
    pub image: String,
    pub port: u16,
    /// An address that answers 200 when the application works.
    #[serde(default = "root")]
    health: String,
    /// Makes it public, with HTTPS.
    pub domain: Option<String>,
    /// The path that receives passwords: ten tries a minute for each visitor.
    pub login: Option<String>,
    #[serde(default)]
    pub uses: BTreeSet<Use>,
    #[serde(default)]
    pub scale: Scale,
    /// Settings that are not secret.
    #[serde(default)]
    env: BTreeMap<String, String>,
    /// Instead of the command of the image.
    #[serde(default)]
    command: Vec<String>,
    /// What one copy normally needs. More copies start when it needs more.
    #[serde(default = "cpu")]
    cpu: String,
    /// What one copy may use at most.
    #[serde(default = "memory")]
    memory: String,
    /// Let it open HTTPS connections to the internet.
    #[serde(default)]
    internet: bool,
    /// The user number to run as, when the image names none or names root.
    #[serde(default)]
    user: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Use {
    Postgres,
    Valkey,
    Rustfs,
}

impl Use {
    fn name(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Valkey => "valkey",
            Self::Rustfs => "rustfs",
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scale {
    pub min: u16,
    pub max: u16,
}

impl Default for Scale {
    fn default() -> Self {
        Self { min: 1, max: 1 }
    }
}

fn root() -> String {
    "/".into()
}

fn cpu() -> String {
    "100m".into()
}

fn memory() -> String {
    "256Mi".into()
}

impl App {
    pub fn validate(&self, name: &str, on: &[&str]) -> Result<()> {
        // Also the name of its database and its bucket, which must be longer than two letters.
        if name.len() < 3
            || name.len() > 30
            || !name.starts_with(|first: char| first.is_ascii_lowercase())
            || name.contains('.')
            || !crate::provision::is_rfc1123_hostname(name)
            || [
                "postgres",
                "platform",
                "template0",
                "template1",
                "true",
                "false",
                "yes",
                "off",
                "null",
            ]
            .contains(&name)
        {
            bail!("apps.{name}: a name has 3 to 30 lowercase letters, digits and hyphens, and starts with a letter. `postgres`, `platform`, `infisical` and words like `true` are taken");
        }
        let last = self.image.rsplit('/').next().unwrap_or_default();
        let fixed = self.image.contains("@sha256:")
            || last
                .split_once(':')
                .is_some_and(|(_, tag)| !tag.is_empty() && tag != "latest");
        if !fixed {
            bail!(
                "apps.{name}: {} has no fixed version. Write one, such as {}:1.4.0",
                self.image,
                self.image.trim_end_matches(":latest")
            );
        }
        if self.port < 1024 {
            bail!("apps.{name}: port {} needs root rights. Let the application use a port above 1023, such as 8080", self.port);
        }
        if !self.health.starts_with('/') {
            bail!("apps.{name}: `health` is a path, such as /healthz");
        }
        if let Some(login) = &self.login {
            if !login.starts_with('/') || login.contains(['`', ' ']) {
                bail!("apps.{name}: `login` is a path, such as /login");
            }
            if self.domain.is_none() {
                bail!("apps.{name}: `login` limits visitors from the internet, so it needs a `domain`");
            }
        }
        if self.scale.min == 0 || self.scale.max < self.scale.min {
            bail!("apps.{name}: `scale` needs a min of at least 1, and a max that is not smaller");
        }
        for (needed, service) in [(Use::Postgres, "postgres"), (Use::Rustfs, "rustfs")] {
            if self.uses.contains(&needed) && !on.contains(&service) {
                bail!("apps.{name} uses {service}, which is off. Turn it on: services: {{{service}: on}}");
            }
        }
        for key in self.env.keys() {
            check_variable(key)?;
            if key == "PORT" {
                bail!("apps.{name}: PORT is always the `port` of the application");
            }
        }
        Ok(())
    }

    /// The values for the module. They can be read in the cluster: no passwords.
    fn inputs(&self, name: &str, secrets: &str, registry: bool) -> Value {
        json!({
            "name": name,
            "image": self.image,
            "port": self.port,
            "health": self.health,
            "uses": self.uses,
            "min": self.scale.min,
            "max": self.scale.max,
            "env": self.env,
            "command": self.command,
            "cpu": self.cpu,
            "memory": self.memory,
            "internet": self.internet,
            "user": self.user,
            "registry": registry,
            "secrets": secrets,
        })
    }
}

pub fn check_variable(name: &str) -> Result<()> {
    if name.is_empty()
        || name.starts_with(|first: char| first.is_ascii_digit())
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    {
        bail!("{name:?} is not a name for a setting: use capital letters, digits and _");
    }
    Ok(())
}

/// What Flux has to install for the applications.
pub fn manifests(platform: &Platform, store: &mut Store) -> Result<Vec<Value>> {
    let mut objects = Vec::new();
    for (name, app) in &platform.apps {
        let full = format!("app-{name}");
        // Changes with the passwords, and says nothing about them: without the
        // key, which stays on this computer, nobody can test a guess.
        let secrets = json!([connections(name, app, store)?, store.app_secrets(name)]).to_string();
        let fingerprint = store.fingerprint(&secrets)?;
        let mut depends: Vec<Value> = std::iter::once("base")
            .chain(platform.services.enabled())
            .map(|name| json!({"name": name}))
            .collect();
        if app.uses.contains(&Use::Postgres) {
            objects.push(database(name));
            depends.push(json!({"name": format!("database-{name}")}));
        }
        let registry = platform.apps_from_registry().any(|found| found == name);
        let mut module = kustomization(&full, "app", json!(depends));
        let settings = as_settings(&json!([app.inputs(name, &fingerprint, registry)]));
        module["spec"]["postBuild"] = json!({"substitute": {"NAME": name, "SETTINGS": settings}});
        objects.push(module);
    }
    Ok(objects)
}

/// JSON for a module. Flux would read << as the start of a template.
pub fn as_settings(value: &Value) -> String {
    value.to_string().replace('<', "\\u003c")
}

/// The module that makes the database of one application or service.
pub fn database(name: &str) -> Value {
    let mut module = kustomization(
        &format!("database-{name}"),
        "database",
        json!([{"name": "postgres"}]),
    );
    module["spec"]["postBuild"] = json!({"substitute": {"NAME": name}});
    // Ready when PostgreSQL has it, not when it has been asked for.
    module["spec"]["healthCheckExprs"] = json!([{
        "apiVersion": "postgresql.cnpg.io/v1",
        "current": "has(status.applied) && status.applied",
    }]);
    module
}

/// The user of a database, for PostgreSQL itself.
pub fn database_login(name: &str, password: &str) -> Value {
    let mut login = secret(
        "postgres",
        &format!("app-{name}"),
        json!({"username": name, "password": password}),
    );
    login["type"] = "kubernetes.io/basic-auth".into();
    // The operator changes the password in the database too.
    login["metadata"]["labels"] = json!({"cnpg.io/reload": "true"});
    login
}

/// The environment variables with which an application finds its services.
fn connections(name: &str, app: &App, store: &mut Store) -> Result<Value> {
    let mut variables = json!({});
    for service in &app.uses {
        let password = password(name, *service, store)?;
        match service {
            Use::Postgres => {
                variables["DATABASE_URL"] = format!(
                    "postgresql://{name}:{password}@postgres-rw.postgres.svc.cluster.local:5432/{name}?sslmode=verify-full&sslrootcert=/etc/klab/postgres/ca.crt"
                )
                .into();
            }
            Use::Valkey => {
                let address =
                    format!("redis://:{password}@valkey.app-{name}.svc.cluster.local:6379");
                variables["VALKEY_URL"] = address.clone().into();
                variables["REDIS_URL"] = address.into();
            }
            Use::Rustfs => {
                // Names that the S3 libraries read by themselves.
                for (key, value) in [
                    (
                        "AWS_ENDPOINT_URL_S3",
                        "http://rustfs-svc.rustfs.svc.cluster.local:9000",
                    ),
                    ("AWS_REGION", "us-east-1"),
                    ("AWS_ACCESS_KEY_ID", name),
                    ("AWS_SECRET_ACCESS_KEY", &password),
                    ("S3_BUCKET", name),
                ] {
                    variables[key] = value.into();
                }
            }
        }
    }
    Ok(variables)
}

fn password(name: &str, service: Use, store: &mut Store) -> Result<String> {
    store.password(&format!("app-{name}-{}", service.name()))
}

/// The passwords of one application, for it and for the services it uses.
pub fn credentials(name: &str, app: &App, store: &mut Store) -> Result<Vec<Value>> {
    let full = format!("app-{name}");
    let mut objects = vec![namespace(&full)];
    for service in &app.uses {
        let password = password(name, *service, store)?;
        match service {
            Use::Postgres => {
                let (certificate, _) = store.authority("postgres-ca", "PostgreSQL")?;
                objects.push(secret(&full, "postgres-ca", json!({"ca.crt": certificate})));
                objects.push(database_login(name, &password));
            }
            Use::Valkey => {
                objects.push(secret(
                    &full,
                    "valkey",
                    json!({"VALKEY_PASSWORD": password}),
                ));
            }
            Use::Rustfs => {
                objects.push(secret("rustfs", &full, json!({"S3_SECRET": password})));
            }
        }
    }
    objects.push(secret(&full, "connections", connections(name, app, store)?));
    objects.push(secret(&full, "secrets", json!(store.app_secrets(name))));
    Ok(objects)
}

pub fn list(kubectl: &Kubectl, platform: &Platform) -> Result<()> {
    let running = kubectl.items("deployments")?;
    println!("{:<20} {:<9} {:<26} IMAGE", "APP", "READY", "USES");
    for (name, app) in &platform.apps {
        let found = running
            .iter()
            .find(|item| item["metadata"]["namespace"] == format!("app-{name}"));
        let ready = found.map_or("-".to_owned(), |item| {
            let count = |value: &Value| value.as_u64().unwrap_or(0);
            format!(
                "{}/{}",
                count(&item["status"]["readyReplicas"]),
                count(&item["spec"]["replicas"])
            )
        });
        let uses: Vec<&str> = app.uses.iter().map(|service| service.name()).collect();
        println!(
            "{name:<20} {ready:<9} {:<26} {}",
            if uses.is_empty() {
                "-".to_owned()
            } else {
                uses.join(",")
            },
            app.image
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn platform(apps: &str) -> Result<Platform> {
        Platform::parse(&format!(
            "name: lab\nnodes: [{{host: local}}]\nservices: {{postgres: on}}\napps: {apps}"
        ))
    }

    fn error(apps: &str) -> String {
        format!("{:#}", platform(apps).unwrap_err())
    }

    #[test]
    fn explains_what_cannot_work() {
        for (app, part) in [
            ("{shop: {image: a/b, port: 3000}}", "fixed version"),
            ("{shop: {image: 'a/b:latest', port: 3000}}", "a/b:1.4.0"),
            (
                "{shop: {image: 'host:5000/b', port: 3000}}",
                "fixed version",
            ),
            ("{shop: {image: 'b:1', port: 80}}", "above 1023"),
            (
                "{shop: {image: 'b:1', port: 3000, uses: [rustfs]}}",
                "which is off",
            ),
            (
                "{shop: {image: 'b:1', port: 3000, scale: {min: 3, max: 2}}}",
                "scale",
            ),
            (
                "{shop: {image: 'b:1', port: 3000, env: {a-b: '1'}}}",
                "capital letters",
            ),
            ("{platform: {image: 'b:1', port: 3000}}", "are taken"),
            ("{Shop: {image: 'b:1', port: 3000}}", "lowercase"),
            ("{shop: {image: 'b:1', port: 3000, uses: [mysql]}}", "mysql"),
        ] {
            assert!(error(app).contains(part), "{app}: {}", error(app));
        }
        platform("{shop: {image: 'host:5000/b:1.2', port: 3000, uses: [postgres, valkey]}}")
            .unwrap();
    }

    #[test]
    fn settings_arrive_unchanged() {
        let folder = tempfile::tempdir().unwrap();
        let mut store = Store::open(folder.path()).unwrap();
        let value = r#"a << b >> "q" $5 ${X}"#;
        let mut platform = platform("{shop: {image: 'b:1', port: 3000}}").unwrap();
        let shop = platform.apps.get_mut("shop").unwrap();
        shop.env.insert("TEXT".into(), value.into());
        let objects = manifests(&platform, &mut store).unwrap();
        let settings = objects[0]["spec"]["postBuild"]["substitute"]["SETTINGS"]
            .as_str()
            .unwrap();
        assert!(!settings.contains("<<"));
        let read: Value = serde_json::from_str(settings).unwrap();
        assert_eq!(read[0]["env"]["TEXT"], value);
    }

    #[test]
    fn passwords_go_into_secrets_only() {
        let folder = tempfile::tempdir().unwrap();
        let mut store = Store::open(folder.path()).unwrap();
        let platform =
            platform("{shop: {image: 'b:1', port: 3000, uses: [postgres, valkey]}}").unwrap();
        store.set_app_secret("shop", "STRIPE_KEY", "very-secret");
        let before = json!(manifests(&platform, &mut store).unwrap()).to_string();
        // `klab plan` does this too, and must not write anything.
        assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 0);
        let secrets = credentials("shop", &platform.apps["shop"], &mut store).unwrap();
        let text = json!(secrets).to_string();
        for password in ["app-shop-postgres", "app-shop-valkey"] {
            let password = store.password(password).unwrap();
            assert!(text.contains(&password) && !before.contains(&password));
        }
        assert!(text.contains("very-secret") && !before.contains("very-secret"));

        // Another password is a visible change, so that the application restarts.
        assert_eq!(
            json!(manifests(&platform, &mut store).unwrap()).to_string(),
            before
        );
        store.set_app_secret("shop", "STRIPE_KEY", "other");
        assert_ne!(
            json!(manifests(&platform, &mut store).unwrap()).to_string(),
            before
        );
    }
}
