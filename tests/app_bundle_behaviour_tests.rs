//! What each built-in app bundle replaces, on a small file in the format
//! it targets.
//!
//! `builtin_bundles_tests` checks that every bundle loads; this checks that
//! it works. Each case runs `--app <name>` on one file and asserts that every
//! secret is gone and the surrounding structure is kept. Each case also holds
//! at least one value that a run without the bundle leaves alone, so the
//! case fails if the bundle stops doing its part.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

struct Case {
    app: &'static str,
    /// Relative path: bundle profiles select files by name and directory.
    file: &'static str,
    content: &'static str,
    /// Must not appear in the output.
    secrets: &'static [&'static str],
    /// Must appear in the output unchanged.
    kept: &'static [&'static str],
}

const CASES: &[Case] = &[
    Case {
        app: "ansible",
        file: "group_vars/all.yml",
        content: r#"all:
  vars:
    ansible_ssh_pass: tulipriver9
    ansible_become_pass: marbleoak4
    ansible_host: web01
"#,
        secrets: &[r#"tulipriver9"#, r#"marbleoak4"#],
        kept: &[r#"ansible_host: web01"#],
    },
    Case {
        app: "aws-cli",
        file: ".aws/credentials",
        content: r#"[default]
aws_access_key_id = test-key-id-0042
aws_secret_access_key = test-secret-value-0042
role_arn = arn:aws:iam::123456789012:role/deploy
region = us-east-1
"#,
        secrets: &[
            r#"test-key-id-0042"#,
            r#"test-secret-value-0042"#,
            r#"123456789012"#,
        ],
        kept: &[r#"region = us-east-1"#],
    },
    Case {
        app: "bruno",
        file: "login.bru",
        content: r#"meta {
  name: login
}

auth:basic {
  username: carolwhite
  password: violetpine7
}
"#,
        secrets: &[r#"violetpine7"#, r#"carolwhite"#],
        kept: &[r#"name: login"#],
    },
    Case {
        app: "circleci",
        file: ".circleci/config.yml",
        content: r#"version: 2.1
jobs:
  build:
    docker:
      - image: cimg/base:stable
        auth:
          username: ciuser
          password: amberfox55
    environment:
      DEPLOY_KEY: quietlake31
"#,
        secrets: &[r#"amberfox55"#, r#"quietlake31"#],
        kept: &[r#"image: cimg/base:stable"#],
    },
    Case {
        app: "datadog",
        file: "datadog.yaml",
        content: r#"api_key: 0123456789abcdef0123456789abcdef
hostname: web17.prod.acme.io
logs_enabled: true
"#,
        secrets: &[r#"0123456789abcdef0123456789abcdef"#, r#"web17.prod"#],
        kept: &[r#"logs_enabled: true"#],
    },
    Case {
        app: "dataiku",
        file: "connections.json",
        content: r#"{"pg": {"params": {"password": "slatebird82", "user": "svc_dku_reader", "port": 5432}}}
"#,
        secrets: &[r#"slatebird82"#, r#"svc_dku_reader"#],
        kept: &[r#""port": 5432"#],
    },
    Case {
        app: "django",
        file: ".env",
        content: r#"DEBUG=False
EMAIL_HOST_USER=mailbot77
EMAIL_HOST_PASSWORD=copperwren6
"#,
        secrets: &[r#"copperwren6"#, r#"mailbot77"#],
        kept: &[r#"DEBUG=False"#],
    },
    Case {
        app: "docker-compose",
        file: "docker-compose.yml",
        content: r#"services:
  db:
    image: postgres:16
    environment:
      POSTGRES_USER: shopadmin
      POSTGRES_PASSWORD: cedarmoth29
"#,
        secrets: &[r#"cedarmoth29"#, r#"shopadmin"#],
        kept: &[r#"image: postgres:16"#],
    },
    Case {
        app: "elasticsearch",
        file: "elasticsearch.yml",
        content: r#"cluster.name: prod
s3:
  client:
    default:
      access_key: plainkey88zz
xpack:
  security:
    http:
      ssl:
        keystore:
          secure_password: indigoelk13
"#,
        secrets: &[r#"indigoelk13"#, r#"plainkey88zz"#],
        kept: &[r#"cluster.name: prod"#],
    },
    Case {
        app: "fstab",
        file: "fstab",
        content: r#"//fileserver01/share /mnt/share cifs username=dave,password=birchgull8,uid=1000 0 0
"#,
        secrets: &[r#"birchgull8"#, r#"dave"#],
        kept: &[r#"/mnt/share cifs"#],
    },
    Case {
        app: "github-actions",
        file: ".github/workflows/ci.yml",
        content: r#"on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    env:
      DEPLOY_TOKEN: hazelotter71
"#,
        secrets: &[r#"hazelotter71"#],
        kept: &[r#"runs-on: ubuntu-latest"#],
    },
    Case {
        app: "grafana",
        file: "grafana.ini",
        content: r#"[security]
admin_user = admin
admin_password = rubyheron23
secret_key = lilacgnu12zz
"#,
        secrets: &[r#"rubyheron23"#, r#"lilacgnu12zz"#],
        kept: &[r#"[security]"#],
    },
    Case {
        app: "har",
        file: "session.har",
        content: r#"{"log": {"entries": [{"request": {"url": "https://billing7.acme.io/v1/items?api_key=Zx81kQ0pLmN4vB7cR2tY", "headers": [], "cookies": [{"name": "pref", "value": "q7Hk2mPz9LwX"}]}}]}}
"#,
        secrets: &[r#"Zx81kQ0pLmN4vB7cR2tY"#, r#"billing7"#, r#"q7Hk2mPz9LwX"#],
        kept: &[r#""entries""#],
    },
    Case {
        app: "heroku",
        file: "app.json",
        content: r#"{"name": "shop", "env": {"PAYMENT_KEY": {"value": "mossfinch38"}}}
"#,
        secrets: &[r#"mossfinch38"#],
        kept: &[r#""name": "shop""#],
    },
    Case {
        app: "insomnia",
        file: "insomnia.json",
        content: r#"{"resources": [{"_type": "request", "authentication": {"type": "basic", "username": "erinwalsh", "password": "pearlcrane5"}}]}
"#,
        secrets: &[r#"pearlcrane5"#, r#"erinwalsh"#],
        kept: &[r#""_type": "request""#],
    },
    Case {
        app: "laravel",
        file: ".env",
        content: r#"APP_NAME=Shop
APP_KEY=base64:Q2hhbmdlTWVDaGFuZ2VNZUNoYW5nZU1lQ2hhbmdlTWU=
MAIL_PASSWORD=tealgrouse4
"#,
        secrets: &[
            r#"Q2hhbmdlTWVDaGFuZ2VNZUNoYW5nZU1lQ2hhbmdlTWU="#,
            r#"tealgrouse4"#,
        ],
        kept: &[r#"APP_NAME=Shop"#],
    },
    Case {
        app: "mongodb",
        file: ".env",
        content: r#"NODE_ENV=production
MONGODB_USERNAME=mongoapp
MONGODB_PASSWORD=onyxmarten2
"#,
        secrets: &[r#"onyxmarten2"#, r#"mongoapp"#],
        kept: &[r#"NODE_ENV=production"#],
    },
    Case {
        app: "mysql",
        file: "my.cnf",
        content: r#"[client]
user = backupbot
password = coralvole61
port = 3306
"#,
        secrets: &[r#"coralvole61"#, r#"backupbot"#],
        kept: &[r#"port = 3306"#],
    },
    Case {
        app: "postman",
        file: "api.postman_collection.json",
        content: r#"{"info": {"name": "api"}, "item": [{"request": {"auth": {"type": "apikey", "apikey": [{"key": "value", "value": "jadeibis77"}]}}}]}
"#,
        secrets: &[r#"jadeibis77"#],
        kept: &[r#""name": "api""#],
    },
    Case {
        app: "rails",
        file: "database.yml",
        content: r#"production:
  adapter: postgresql
  username: railsapp
  password: plumhawk46
"#,
        secrets: &[r#"plumhawk46"#, r#"railsapp"#],
        kept: &[r#"adapter: postgresql"#],
    },
    Case {
        app: "splunk",
        file: "server.conf",
        content: r#"[general]
serverName = idx1
pass4SymmKey = tidewolf8x
"#,
        secrets: &[r#"tidewolf8x"#],
        kept: &[r#"[general]"#],
    },
    Case {
        app: "spring-boot",
        file: "application.yml",
        content: r#"spring:
  datasource:
    url: jdbc:h2:mem:test
    username: springapp
    password: tawnyskua3
"#,
        secrets: &[r#"tawnyskua3"#, r#"springapp"#],
        kept: &[r#"spring:"#],
    },
    Case {
        app: "terraform",
        file: "terraform.tfvars",
        content: r#"region = "eu-west-1"
db_password = "olivetern88"
deploy_key = "ashgecko55"
"#,
        secrets: &[r#"olivetern88"#, r#"ashgecko55"#],
        kept: &[r#"region = "eu-west-1""#],
    },
    Case {
        app: "redis",
        file: "redis.conf",
        content: r#"port 6379
requirepass sablelynx4
masterauth fernkite62
"#,
        secrets: &[r#"sablelynx4"#, r#"fernkite62"#],
        kept: &[r#"port 6379"#],
    },
    Case {
        app: "kubernetes",
        file: "db-secret.yaml",
        content: r#"apiVersion: v1
kind: Secret
metadata:
  name: db
stringData:
  DB_USER: kubeapp
  DB_PASS: goldvireo9
"#,
        secrets: &[r#"kubeapp"#, r#"goldvireo9"#],
        kept: &[r#"kind: Secret"#, r#"name: db"#],
    },
];

fn run(dir: &Path, case: &Case, with_app: bool) -> Output {
    let cfg = dir.join("cfg");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_scour-secrets"));
    cmd.current_dir(dir)
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", &cfg)
        .env("APPDATA", &cfg)
        .env("SCOUR_SECRETS_NO_SETTINGS", "1")
        // Use the bundles compiled into the binary, not a user's copies.
        .env("SCOUR_SECRETS_APPS_DIR", dir.join("no-apps"))
        .env_remove("SCOUR_SECRETS_CONFIG")
        .arg("--no-write-back");
    if with_app {
        cmd.args(["--app", case.app]);
    }
    cmd.args([case.file, "-o", "-"]).output().unwrap()
}

#[test]
fn each_bundle_replaces_the_secrets_of_its_format() {
    let mut failures = Vec::new();
    for case in CASES {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(case.file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, case.content).unwrap();
        fs::create_dir_all(dir.path().join("no-apps")).unwrap();

        let out = run(dir.path(), case, true);
        let text = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() {
            failures.push(format!(
                "{}: exit {:?}\n{}",
                case.app,
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            ));
            continue;
        }
        for secret in case.secrets {
            if text.contains(secret) {
                failures.push(format!("{}: {secret:?} survived:\n{text}", case.app));
            }
        }
        for kept in case.kept {
            if !text.contains(kept) {
                failures.push(format!("{}: {kept:?} was changed:\n{text}", case.app));
            }
        }

        let plain = run(dir.path(), case, false);
        let plain = String::from_utf8_lossy(&plain.stdout);
        if !case.secrets.iter().any(|s| plain.contains(s)) {
            failures.push(format!(
                "{}: every secret is replaced without the bundle too; add one only the bundle finds",
                case.app
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

#[test]
fn every_bundle_has_a_case() {
    let tested = [
        // Covered in apps_cli_tests.rs and app_bundle_tests.rs.
        "gitlab",
        "nginx",
        "postgresql",
    ];
    let apps = Path::new(env!("CARGO_MANIFEST_DIR")).join("apps");
    let mut missing: Vec<String> = fs::read_dir(apps)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| !tested.contains(&name.as_str()) && !CASES.iter().any(|c| c.app == name))
        .collect();
    missing.sort();
    assert!(
        missing.is_empty(),
        "bundles with no behaviour test: {missing:?}"
    );
}
