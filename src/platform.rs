//! `klab.yaml`: the one file that describes a platform.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value};

use crate::{
    apps::App,
    cli::{GpuMode, NodeRole},
    ssh::LOCAL,
};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Platform {
    pub name: String,
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub services: Services,
    #[serde(default)]
    pub apps: BTreeMap<String, App>,
    /// Needed as soon as something has a domain.
    pub certificates: Option<Certificates>,
    /// Where `klab backup` saves everything.
    pub backup: Option<Backup>,
    #[serde(default)]
    pub overrides: Overrides,
}

/// Which services to install. What is not mentioned is off.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Services {
    postgres: Switch,
    rustfs: Switch,
    forgejo: Forgejo,
    monitoring: Switch,
    infisical: Switch,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(try_from = "Value")]
pub struct Forgejo {
    on: Switch,
    domain: Option<String>,
    /// Build images when somebody pushes.
    builds: Switch,
}

impl TryFrom<Value> for Forgejo {
    type Error = String;

    /// On, off, or on with a domain.
    fn try_from(value: Value) -> Result<Self, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Public {
            domain: String,
            #[serde(default)]
            builds: Switch,
        }
        if value.is_mapping() {
            let public: Public = serde_yaml::from_value(value).map_err(|error| {
                format!("forgejo is on, off or {{domain: NAME, builds: on}}: {error}")
            })?;
            return Ok(Self {
                on: Switch(true),
                domain: Some(public.domain),
                builds: public.builds,
            });
        }
        Ok(Self {
            on: Switch::try_from(value)?,
            domain: None,
            builds: Switch(false),
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificates {
    /// For messages of the authority about the certificates.
    pub email: String,
    /// Another authority than Let's Encrypt, such as the one of a company.
    #[serde(default = "lets_encrypt")]
    pub server: String,
    /// The file with its certificate, when computers do not know it.
    pub ca: Option<std::path::PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    /// A folder on another disk, or a place restic knows, such as S3.
    pub to: String,
}

fn lets_encrypt() -> String {
    "https://acme-v02.api.letsencrypt.org/directory".into()
}

/// Something that the internet can reach.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Site {
    pub name: String,
    pub namespace: String,
    pub domain: String,
    pub url: String,
    /// A path that visitors may use only a few times each minute.
    pub login: String,
}

impl Services {
    pub fn enabled(&self) -> impl Iterator<Item = &'static str> {
        [
            ("postgres", self.postgres),
            ("rustfs", self.rustfs),
            ("forgejo", self.forgejo.on),
            ("monitoring", self.monitoring),
            ("infisical", self.infisical),
        ]
        .into_iter()
        .filter(|(_, switch)| switch.0)
        .map(|(name, _)| name)
    }
}

/// `on` or `off`. YAML itself knows only `true` and `false`.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(try_from = "Value")]
struct Switch(bool);

impl TryFrom<Value> for Switch {
    type Error = String;

    fn try_from(value: Value) -> Result<Self, String> {
        match (value.as_bool(), value.as_str()) {
            (Some(on), _) => Ok(Self(on)),
            (_, Some("on")) => Ok(Self(true)),
            (_, Some("off")) => Ok(Self(false)),
            _ => Err("a service is either on or off".to_owned()),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    /// `local`, an IP address, a DNS name or an OpenSSH alias.
    pub host: String,
    role: Option<NodeRole>,
    #[serde(default)]
    pub gpu: GpuMode,
    /// Let ordinary containers run on this GPU worker too.
    #[serde(default)]
    pub shared: bool,
    /// The address Kubernetes uses. Normally found by klab.
    pub address: Option<IpAddr>,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub key: Option<PathBuf>,
}

/// Other versions and settings than klab's tested ones, for urgent fixes.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Overrides {
    /// For example v1.36.9+k0s.0
    pub kubernetes: Option<String>,
    /// By the name of the chart: cilium, openebs, flux-operator, flux-instance.
    #[serde(default)]
    pub charts: BTreeMap<String, ChartOverride>,
    /// Another commit of the modules than the one klab was tested with.
    pub modules: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChartOverride {
    pub version: Option<String>,
    /// Merged into klab's own values.
    #[serde(default)]
    pub values: Mapping,
}

impl Platform {
    pub fn load(path: &Path) -> Result<Self> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => bail!(
                "{} does not exist. Create it with: klab init",
                path.display()
            ),
            Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
        };
        Self::parse(&text).with_context(|| format!("{} is not valid", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let platform: Self = serde_yaml::from_str(text)?;
        platform.validate()?;
        Ok(platform)
    }

    /// The machine whose address is the address of the Kubernetes API.
    pub fn first_controller(&self) -> &Node {
        self.nodes
            .iter()
            .find(|node| self.role(node) != NodeRole::Worker)
            .expect("validated: there is a controller")
    }

    pub fn role(&self, node: &Node) -> NodeRole {
        node.role.unwrap_or(NodeRole::ControllerWorker)
    }

    /// Everything that is public. Nothing else can be reached from outside.
    pub fn sites(&self) -> Vec<Site> {
        let forgejo = self.services.forgejo.domain.iter().map(|domain| Site {
            name: "forgejo".into(),
            namespace: "forgejo".into(),
            domain: domain.clone(),
            url: "http://forgejo-http.forgejo.svc.cluster.local:3000".into(),
            login: "/user/login".into(),
        });
        let apps = self.apps.iter().filter_map(|(name, app)| {
            Some(Site {
                name: format!("app-{name}"),
                namespace: format!("app-{name}"),
                domain: app.domain.clone()?,
                url: format!("http://app.app-{name}.svc.cluster.local"),
                login: app.login.clone().unwrap_or_default(),
            })
        });
        forgejo.chain(apps).collect()
    }

    /// The domain under which Forgejo stores images.
    pub fn registry(&self) -> Option<&str> {
        self.services.forgejo.domain.as_deref()
    }

    pub fn builds(&self) -> bool {
        self.services.forgejo.builds.0
    }

    /// Applications whose image is on Forgejo.
    pub fn apps_from_registry(&self) -> impl Iterator<Item = &str> {
        let start = self.registry().map(|domain| format!("{domain}/"));
        self.apps.iter().filter_map(move |(name, app)| {
            app.image
                .starts_with(start.as_deref()?)
                .then_some(name.as_str())
        })
    }

    /// The certificate of a private authority. Empty without one.
    pub fn authority(&self) -> Result<String> {
        match self.certificates.as_ref().and_then(|own| own.ca.as_ref()) {
            Some(path) => fs::read_to_string(path)
                .with_context(|| format!("reading certificates.ca, {}", path.display())),
            None => Ok(String::new()),
        }
    }

    fn validate_sites(&self) -> Result<()> {
        let sites = self.sites();
        let mut seen = BTreeSet::new();
        for site in &sites {
            let domain = &site.domain;
            if !domain.contains('.') || !crate::provision::is_rfc1123_hostname(domain) {
                bail!("{domain:?} is not a domain. Write it like shop.example.com, in small letters and without https://");
            }
            if !seen.insert(domain) {
                bail!("the domain {domain} is used twice");
            }
        }
        if !sites.is_empty() && self.certificates.is_none() {
            bail!("a public domain needs a certificate. Add your address for messages about it: certificates: {{email: you@example.com}}");
        }
        if let Some(certificates) = &self.certificates {
            if !certificates.email.contains('@') || !certificates.server.starts_with("https://") {
                bail!("`certificates` needs an `email`, and its `server` starts with https://");
            }
        }
        Ok(())
    }

    /// Machines that run ordinary containers.
    pub fn workers(&self) -> usize {
        self.nodes
            .iter()
            .filter(|node| self.role(node) != NodeRole::Controller)
            .count()
    }

    fn validate(&self) -> Result<()> {
        check_name(&self.name)?;
        if self.nodes.is_empty() {
            bail!("`nodes` needs at least one machine, for example: - host: {LOCAL}");
        }
        let mut seen = BTreeSet::new();
        for node in &self.nodes {
            if node.role.is_none() && self.nodes.len() > 1 {
                bail!("node {}: with several machines, each needs a `role`: controller, worker or controller+worker", node.host);
            }
            if !seen.insert((&node.host, node.port)) {
                bail!("node {} is listed twice", node.host);
            }
            if node.host == LOCAL
                && (node.user.is_some() || node.port.is_some() || node.key.is_some())
            {
                bail!("node {LOCAL} is this machine and needs no `user`, `port` or `key`");
            }
            if node.shared && self.role(node) != NodeRole::Worker {
                bail!("node {}: `shared` is for GPU workers; a controller+worker always runs ordinary containers", node.host);
            }
        }
        if self
            .nodes
            .iter()
            .all(|node| self.role(node) == NodeRole::Worker)
        {
            bail!("one machine must have the role controller or controller+worker");
        }
        if self
            .nodes
            .iter()
            .all(|node| self.role(node) == NodeRole::Controller)
        {
            bail!("no machine can run containers: add a worker, or use the role controller+worker");
        }
        let on: Vec<&str> = self.services.enabled().collect();
        if on.contains(&"infisical") && !on.contains(&"postgres") {
            bail!("infisical keeps its data in postgres, which is off. Turn it on: services: {{postgres: on}}");
        }
        for (name, app) in &self.apps {
            app.validate(name, &on)?;
        }
        self.validate_sites()?;
        if let Some(backup) = &self.backup {
            crate::backup::check_place(&backup.to)?;
        }
        if let Some(commit) = &self.overrides.modules {
            if commit.len() != 40 || !commit.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                bail!("overrides.modules must be a complete commit: 40 letters and digits");
            }
        }
        Ok(())
    }
}

/// Names become part of Kubernetes names and of folders.
fn check_name(name: &str) -> Result<()> {
    if name.len() > 40 || name.contains('.') || !crate::provision::is_rfc1123_hostname(name) {
        bail!("the name {name:?} may only have lowercase letters, digits and hyphens, and at most 40 of them");
    }
    Ok(())
}

/// Put `changes` over `base`: mappings are merged, everything else is replaced.
pub fn merge(base: &mut Value, changes: &Value) {
    match (base, changes) {
        (Value::Mapping(base), Value::Mapping(changes)) => {
            for (key, change) in changes {
                match base.get_mut(key) {
                    Some(value) => merge(value, change),
                    None => {
                        base.insert(key.clone(), change.clone());
                    }
                }
            }
        }
        (base, changes) => *base = changes.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn error(text: &str) -> String {
        format!("{:#}", Platform::parse(text).unwrap_err())
    }

    #[test]
    fn only_what_has_a_domain_is_public() {
        let parse =
            |more: &str| Platform::parse(&format!("name: lab\nnodes: [{{host: local}}]\n{more}"));
        let mail = "certificates: {email: a@example.com}";
        let quiet = "apps: {shop: {image: 'b:1', port: 3000}}\nservices: {forgejo: on}";
        assert!(parse(quiet).unwrap().sites().is_empty());
        let open = "apps: {shop: {image: 'b:1', port: 3000, domain: shop.example.com, login: /in}}\nservices: {forgejo: {domain: git.example.com}}";
        let sites = parse(&format!("{open}\n{mail}")).unwrap().sites();
        let domains: Vec<&str> = sites.iter().map(|site| site.domain.as_str()).collect();
        assert_eq!(domains, ["git.example.com", "shop.example.com"]);
        assert_eq!(sites[1].login, "/in");

        for (text, part) in [
            (open.to_owned(), "certificates: {email"),
            (
                format!("{open}\n{mail}").replace("git.", "shop."),
                "used twice",
            ),
            (
                format!("{open}\n{mail}").replace("git.example.com", "https://x.com"),
                "is not a domain",
            ),
            (
                format!("{open}\n{mail}").replace("domain: shop.example.com, ", ""),
                "needs a `domain`",
            ),
            (
                format!("{open}\ncertificates: {{email: me}}"),
                "needs an `email`",
            ),
        ] {
            let error = format!("{:#}", parse(&text).unwrap_err());
            assert!(error.contains(part), "{text}: {error}");
        }
    }

    #[test]
    fn the_smallest_file_is_one_machine() {
        let platform = Platform::parse("name: laptop\nnodes:\n  - host: local\n").unwrap();
        let node = platform.first_controller();
        assert_eq!(platform.role(node), NodeRole::ControllerWorker);
        assert_eq!(node.gpu, GpuMode::Auto);
    }

    #[test]
    fn several_machines_need_roles() {
        let text = "name: a\nnodes:\n  - host: local\n  - host: 10.0.0.2\n    role: worker\n";
        assert!(error(text).contains("needs a `role`"));
    }

    #[test]
    fn refuses_clusters_that_cannot_work() {
        let nodes = |roles: &[&str]| {
            let mut text = "name: a\nnodes:\n".to_owned();
            for (index, role) in roles.iter().enumerate() {
                text += &format!("  - {{host: 10.0.0.{index}, role: {role}}}\n");
            }
            text
        };
        assert!(error(&nodes(&["worker"])).contains("must have the role controller"));
        assert!(error(&nodes(&["controller"])).contains("can run containers"));
        assert!(Platform::parse(&nodes(&["controller", "worker", "worker"])).is_ok());
    }

    #[test]
    fn misspelt_settings_are_errors() {
        assert!(error("name: a\nnodes: [{host: local, gpus: none}]\n").contains("gpus"));
        assert!(error("name: A b\nnodes: [{host: local}]\n").contains("lowercase"));
        assert!(error("name: a\nnodes: [{host: local}, {host: local}]\n").contains("role"));
    }

    #[test]
    fn services_are_on_or_off() {
        let with =
            |services: &str| format!("name: a\nnodes: [{{host: local}}]\nservices: {services}\n");
        let on = |services: &str| -> Vec<&str> {
            Platform::parse(&with(services))
                .unwrap()
                .services
                .enabled()
                .collect()
        };
        assert_eq!(on("{postgres: on, rustfs: off}"), ["postgres"]);
        assert_eq!(on("{rustfs: true}"), ["rustfs"]);
        assert_eq!(on("{forgejo: on}"), ["forgejo"]);
        assert_eq!(
            on("{postgres: on, infisical: on}"),
            ["postgres", "infisical"]
        );
        assert!(
            Platform::parse("name: lab\nnodes: [{host: local}]\nservices: {infisical: on}")
                .is_err()
        );
        assert!(error(&with("{postgres: maybe}")).contains("on or off"));
        assert!(error(&with("{mysql: on}")).contains("mysql"));
    }

    #[test]
    fn overrides_change_only_what_they_name() {
        let mut base: Value = serde_yaml::from_str("a: {b: 1, c: 2}\nd: [1, 2]").unwrap();
        merge(
            &mut base,
            &serde_yaml::from_str("a: {b: 3}\nd: [4]").unwrap(),
        );
        let expected: Value = serde_yaml::from_str("a: {b: 3, c: 2}\nd: [4]").unwrap();
        assert_eq!(base, expected);
    }
}
