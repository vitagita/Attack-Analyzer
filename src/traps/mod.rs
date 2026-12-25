use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use serde::Serialize;
use std::sync::OnceLock;

/// Static or dynamically matched HTTP deception trap rule.
#[derive(Debug, Clone)]
pub struct Rule {
    pub path_prefix: String,
    pub category: &'static str,
    pub severity: &'static str,
    pub description: &'static str,
    pub content_type: &'static str,
    pub status_code: u16,
    pub decoy_body: Vec<u8>,
}

/// API/UI summary representation of a trap rule.
#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub path: &'static str,
    pub category: &'static str,
    pub severity: &'static str,
    pub description: &'static str,
    pub status_code: u16,
    #[serde(skip_serializing_if = "is_false")]
    pub dynamic: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

struct StaticRuleDef {
    path_prefix: &'static str,
    category: &'static str,
    severity: &'static str,
    description: &'static str,
    content_type: &'static str,
    status_code: u16,
    decoy_body: &'static str,
}

impl StaticRuleDef {
    fn to_rule(&self) -> Rule {
        let decoy_body = if self.path_prefix == "/backup.tar.gz" {
            vec![0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03]
        } else {
            self.decoy_body.as_bytes().to_vec()
        };
        Rule {
            path_prefix: self.path_prefix.to_string(),
            category: self.category,
            severity: self.severity,
            description: self.description,
            content_type: self.content_type,
            status_code: self.status_code,
            decoy_body,
        }
    }
}

const DEFAULT_RULES: &[StaticRuleDef] = &[
    StaticRuleDef {
        path_prefix: "/.env",
        category: "env_secret_leak_trap",
        severity: "critical",
        description: "Попытка кражи секретов окружения (/.env) — выдан ложный Canary-токен",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "APP_ENV=production\nDB_CONNECTION=postgres\nDB_HOST=10.240.0.12\nDB_USER=app_admin\nDB_PASSWORD=canary_trap_9f8a1b3c7d\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
    },
    StaticRuleDef {
        path_prefix: "/.git",
        category: "git_repo_exposure_trap",
        severity: "high",
        description: "Сканирование открытого репозитория /.git/config",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote \"origin\"]\n\turl = https://git.internal.corp/secops/canary-honeypot.git\n",
    },
    StaticRuleDef {
        path_prefix: "/panel/api/inbounds",
        category: "vpn_panel_3xui_trap",
        severity: "critical",
        description: "Сканер VPN-панелей (3x-ui / Xray API эксплойт)",
        content_type: "application/json",
        status_code: 200,
        decoy_body: r#"{"success":false,"msg":"session expired: canary_trap_id=3xui_9921","obj":null}"#,
    },
    StaticRuleDef {
        path_prefix: "/xui",
        category: "vpn_panel_xui_trap",
        severity: "high",
        description: "Сканирование панели X-UI",
        content_type: "text/html; charset=utf-8",
        status_code: 200,
        decoy_body: "<!DOCTYPE html><html><head><title>X-UI Panel Login</title></head><body><!-- Canary Trap --></body></html>",
    },
    StaticRuleDef {
        path_prefix: "/api/admin/token",
        category: "vpn_panel_marzban_trap",
        severity: "critical",
        description: "Попытка подбора токена панели Marzban (/api/admin/token)",
        content_type: "application/json",
        status_code: 401,
        decoy_body: r#"{"detail":"Incorrect username or password (canary_trap)"}"#,
    },
    StaticRuleDef {
        path_prefix: "/wp-admin",
        category: "cms_wordpress_trap",
        severity: "medium",
        description: "Автоматический сканер уязвимостей WordPress (/wp-admin)",
        content_type: "text/html; charset=utf-8",
        status_code: 200,
        decoy_body: "<!DOCTYPE html><html><head><title>Log In &lsaquo; WordPress</title></head><body><form name=\"loginform\" id=\"loginform\"></form></body></html>",
    },
    StaticRuleDef {
        path_prefix: "/wp-login.php",
        category: "cms_wordpress_trap",
        severity: "medium",
        description: "Брутфорс-бот WordPress (/wp-login.php)",
        content_type: "text/html; charset=utf-8",
        status_code: 200,
        decoy_body: "<!DOCTYPE html><html><head><title>Log In &lsaquo; WordPress</title></head><body><form name=\"loginform\" id=\"loginform\"></form></body></html>",
    },
    StaticRuleDef {
        path_prefix: "/phpmyadmin",
        category: "db_phpmyadmin_trap",
        severity: "high",
        description: "Сканер баз данных phpMyAdmin",
        content_type: "text/html; charset=utf-8",
        status_code: 200,
        decoy_body: "<!DOCTYPE html><html><head><title>phpMyAdmin</title></head><body><h1>Welcome to phpMyAdmin 5.2.1</h1></body></html>",
    },
    StaticRuleDef {
        path_prefix: "/backup.sql",
        category: "db_dump_leak_trap",
        severity: "critical",
        description: "Попытка скачивания дампа БД (/backup.sql)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "-- MySQL dump 10.13  Distrib 8.0.36\n-- Host: localhost    Database: production\n-- CANARY_TOKEN: sql_dump_trap_triggered\n",
    },
    StaticRuleDef {
        path_prefix: "/obwg.db",
        category: "sqlite_db_steal_trap",
        severity: "critical",
        description: "Попытка прямого скачивания файла базы данных SQLite (/obwg.db)",
        content_type: "application/octet-stream",
        status_code: 200,
        decoy_body: "SQLite format 3\0CANARY_HONEYPOT_TRAP_DO_NOT_USE",
    },
    StaticRuleDef {
        path_prefix: "/config.json",
        category: "config_steal_trap",
        severity: "high",
        description: "Попытка чтения конфигурационного файла (/config.json)",
        content_type: "application/json",
        status_code: 200,
        decoy_body: r#"{"inbounds":[{"port":443,"protocol":"vless","settings":{"decryption":"none","canary":"trap_active"}}]}"#,
    },
    StaticRuleDef {
        path_prefix: "/actuator",
        category: "spring_actuator_trap",
        severity: "high",
        description: "Сканер Spring Boot Actuator (/actuator/env)",
        content_type: "application/json",
        status_code: 200,
        decoy_body: r#"{"activeProfiles":["prod"],"propertySources":[{"name":"systemEnvironment","properties":{"CANARY_TOKEN":{"value":"TRAP_991"}}}]}"#,
    },
    StaticRuleDef {
        path_prefix: "/.aws",
        category: "cloud_aws_secret_trap",
        severity: "critical",
        description: "Попытка кражи ключей AWS (/.aws/credentials)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
    },
    StaticRuleDef {
        path_prefix: "/.ssh",
        category: "ssh_key_steal_trap",
        severity: "critical",
        description: "Попытка кражи приватного SSH-ключа (/.ssh/id_*)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "-----BEGIN OPENSSH PRIVATE KEY-----\nQ0FOQVJZX0hPTkVZUE9UX1RSQVBfS0VZ\n-----END OPENSSH PRIVATE KEY-----\n",
    },
    StaticRuleDef {
        path_prefix: "/id_rsa",
        category: "ssh_key_steal_trap",
        severity: "critical",
        description: "Попытка кражи приватного SSH-ключа (/id_rsa)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "-----BEGIN OPENSSH PRIVATE KEY-----\nQ0FOQVJZX0hPTkVZUE9UX1RSQVBfS0VZ\n-----END OPENSSH PRIVATE KEY-----\n",
    },
    StaticRuleDef {
        path_prefix: "/id_ed25519",
        category: "ssh_key_steal_trap",
        severity: "critical",
        description: "Попытка кражи приватного SSH-ключа (/id_ed25519)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "-----BEGIN OPENSSH PRIVATE KEY-----\nQ0FOQVJZX0hPTkVZUE9UX1RSQVBfS0VZ\n-----END OPENSSH PRIVATE KEY-----\n",
    },
    StaticRuleDef {
        path_prefix: "/server.key",
        category: "tls_key_steal_trap",
        severity: "critical",
        description: "Попытка кражи приватного TLS-ключа (/server.key)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "-----BEGIN PRIVATE KEY-----\nQ0FOQVJZX1RMU19LRVlfVFJBUA==\n-----END PRIVATE KEY-----\n",
    },
    StaticRuleDef {
        path_prefix: "/terraform.tfstate",
        category: "iac_terraform_trap",
        severity: "critical",
        description: "Попытка чтения состояния Terraform (/terraform.tfstate)",
        content_type: "application/json",
        status_code: 200,
        decoy_body: r#"{"version":4,"terraform_version":"1.9.5","outputs":{"canary":{"value":"tfstate_trap_active"}}}"#,
    },
    StaticRuleDef {
        path_prefix: "/docker-compose.yml",
        category: "devops_docker_trap",
        severity: "high",
        description: "Сканирование конфигурации Docker Compose (/docker-compose.yml)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "services:\n  app:\n    image: internal/canary:latest\n    environment:\n      - SECRET_KEY=canary_docker_trap\n",
    },
    StaticRuleDef {
        path_prefix: "/docker-compose.yaml",
        category: "devops_docker_trap",
        severity: "high",
        description: "Сканирование конфигурации Docker Compose (/docker-compose.yaml)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "services:\n  app:\n    image: internal/canary:latest\n",
    },
    StaticRuleDef {
        path_prefix: "/credentials.json",
        category: "cloud_credentials_trap",
        severity: "critical",
        description: "Попытка кражи учётных данных (/credentials.json)",
        content_type: "application/json",
        status_code: 200,
        decoy_body: r#"{"type":"service_account","project_id":"canary-trap-prod","private_key_id":"canary0001"}"#,
    },
    StaticRuleDef {
        path_prefix: "/secrets.json",
        category: "cloud_credentials_trap",
        severity: "critical",
        description: "Попытка кражи секретов (/secrets.json)",
        content_type: "application/json",
        status_code: 200,
        decoy_body: r#"{"api_key":"canary_secret_trap_01","db_password":"canary_db_password"}"#,
    },
    StaticRuleDef {
        path_prefix: "/application_default_credentials.json",
        category: "cloud_credentials_trap",
        severity: "critical",
        description: "Попытка кражи GCP ADC-ключа (/application_default_credentials.json)",
        content_type: "application/json",
        status_code: 200,
        decoy_body: r#"{"type":"authorized_user","client_id":"canary-trap.apps.googleusercontent.com"}"#,
    },
    StaticRuleDef {
        path_prefix: "/gcp-credentials.json",
        category: "cloud_credentials_trap",
        severity: "critical",
        description: "Попытка кражи GCP-секретов (/gcp-credentials.json)",
        content_type: "application/json",
        status_code: 200,
        decoy_body: r#"{"type":"service_account","project_id":"canary-gcp-trap"}"#,
    },
    StaticRuleDef {
        path_prefix: "/google-credentials.json",
        category: "cloud_credentials_trap",
        severity: "critical",
        description: "Попытка кражи Google-секретов (/google-credentials.json)",
        content_type: "application/json",
        status_code: 200,
        decoy_body: r#"{"type":"service_account","project_id":"canary-google-trap"}"#,
    },
    StaticRuleDef {
        path_prefix: "/.config/gcloud",
        category: "cloud_credentials_trap",
        severity: "critical",
        description: "Попытка кражи конфигурации gcloud (/.config/gcloud)",
        content_type: "application/json",
        status_code: 200,
        decoy_body: r#"{"type":"authorized_user","client_id":"canary-gcloud-trap"}"#,
    },
    StaticRuleDef {
        path_prefix: "/auth.json",
        category: "cloud_credentials_trap",
        severity: "high",
        description: "Попытка кражи токенов (/auth.json)",
        content_type: "application/json",
        status_code: 200,
        decoy_body: r#"{"http-basic":{"repo.internal":{"username":"canary","password":"trap_token"}}}"#,
    },
    StaticRuleDef {
        path_prefix: "/credentials",
        category: "cloud_credentials_trap",
        severity: "high",
        description: "Попытка чтения файла учётных данных (/credentials)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "token=canary_credentials_trap\n",
    },
    StaticRuleDef {
        path_prefix: "/config.yml",
        category: "config_steal_trap",
        severity: "high",
        description: "Попытка чтения конфигурации (/config.yml)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "env: production\ncanary: true\n",
    },
    StaticRuleDef {
        path_prefix: "/config.yaml",
        category: "config_steal_trap",
        severity: "high",
        description: "Попытка чтения конфигурации (/config.yaml)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "env: production\ncanary: true\n",
    },
    StaticRuleDef {
        path_prefix: "/config.js",
        category: "config_steal_trap",
        severity: "high",
        description: "Попытка чтения клиентской конфигурации (/config.js)",
        content_type: "application/javascript",
        status_code: 200,
        decoy_body: "window.__CONFIG__={canary:true};\n",
    },
    StaticRuleDef {
        path_prefix: "/sftp-config.json",
        category: "config_steal_trap",
        severity: "high",
        description: "Попытка кражи SFTP-доступов (/sftp-config.json)",
        content_type: "application/json",
        status_code: 200,
        decoy_body: r#"{"type":"sftp","host":"10.240.0.12","user":"deploy","password":"canary_sftp_trap"}"#,
    },
    StaticRuleDef {
        path_prefix: "/.vscode",
        category: "config_steal_trap",
        severity: "high",
        description: "Сканирование конфигурации VSCode (/.vscode/sftp.json)",
        content_type: "application/json",
        status_code: 200,
        decoy_body: r#"{"host":"10.240.0.12","username":"canary","password":"vscode_sftp_trap"}"#,
    },
    StaticRuleDef {
        path_prefix: "/.gitlab-ci.yml",
        category: "config_steal_trap",
        severity: "high",
        description: "Сканирование CI/CD конфигурации (/.gitlab-ci.yml)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "variables:\n  DEPLOY_TOKEN: canary_gitlab_trap\n",
    },
    StaticRuleDef {
        path_prefix: "/.npmrc",
        category: "config_steal_trap",
        severity: "high",
        description: "Попытка кражи npm-токена (/.npmrc)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "//registry.npmjs.org/:_authToken=npm_canary_trap_token\n",
    },
    StaticRuleDef {
        path_prefix: "/.bash_history",
        category: "secret_history_trap",
        severity: "high",
        description: "Попытка чтения истории оболочки (/.bash_history)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "export CANARY_TRAP=1\n",
    },
    StaticRuleDef {
        path_prefix: "/.git-credentials",
        category: "git_repo_exposure_trap",
        severity: "critical",
        description: "Попытка кражи Git-паролей (/.git-credentials)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "https://canary:trap_token_991@git.internal.corp\n",
    },
    StaticRuleDef {
        path_prefix: "/.svn",
        category: "vcs_exposure_trap",
        severity: "high",
        description: "Сканирование репозитория SVN (/.svn/*)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "12\ndir\n1\nhttps://svn.internal.corp/canary\n",
    },
    StaticRuleDef {
        path_prefix: "/.hg",
        category: "vcs_exposure_trap",
        severity: "high",
        description: "Сканирование репозитория Mercurial (/.hg/*)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "[paths]\ndefault = https://hg.internal.corp/canary\n",
    },
    StaticRuleDef {
        path_prefix: "/database.sql",
        category: "db_dump_leak_trap",
        severity: "critical",
        description: "Попытка скачивания дампа БД (/database.sql)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "-- SQL dump canary trap\n",
    },
    StaticRuleDef {
        path_prefix: "/dump.sql",
        category: "db_dump_leak_trap",
        severity: "critical",
        description: "Попытка скачивания дампа БД (/dump.sql)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "-- SQL dump canary trap\n",
    },
    StaticRuleDef {
        path_prefix: "/backup.zip",
        category: "db_dump_leak_trap",
        severity: "critical",
        description: "Попытка скачивания архива бэкапа (/backup.zip)",
        content_type: "application/zip",
        status_code: 200,
        decoy_body: "PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
    },
    StaticRuleDef {
        path_prefix: "/backup.tar.gz",
        category: "db_dump_leak_trap",
        severity: "critical",
        description: "Попытка скачивания архива бэкапа (/backup.tar.gz)",
        content_type: "application/gzip",
        status_code: 200,
        decoy_body: "",
    },
    StaticRuleDef {
        path_prefix: "/vendor/phpunit",
        category: "cve_phpunit_rce_trap",
        severity: "critical",
        description: "Попытка эксплуатации PHPUnit RCE (CVE-2017-9841)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "PHPUnit canary trap\n",
    },
    StaticRuleDef {
        path_prefix: "/_ignition",
        category: "cve_laravel_ignition_trap",
        severity: "critical",
        description: "Попытка эксплуатации Laravel Ignition RCE (CVE-2021-3129)",
        content_type: "application/json",
        status_code: 200,
        decoy_body: r#"{"status":"canary_trap"}"#,
    },
    StaticRuleDef {
        path_prefix: "/storage/logs",
        category: "laravel_log_leak_trap",
        severity: "high",
        description: "Попытка чтения логов Laravel (/storage/logs/laravel.log)",
        content_type: "text/plain; charset=utf-8",
        status_code: 200,
        decoy_body: "[2026-01-01 00:00:00] production.INFO: canary_trap_active\n",
    },
    StaticRuleDef {
        path_prefix: "/wp-content",
        category: "cms_wordpress_trap",
        severity: "medium",
        description: "Сканирование плагинов/тем WordPress (/wp-content)",
        content_type: "text/html; charset=utf-8",
        status_code: 200,
        decoy_body: "<html><body><!-- WordPress Canary --></body></html>",
    },
    StaticRuleDef {
        path_prefix: "/wp-includes",
        category: "cms_wordpress_trap",
        severity: "medium",
        description: "Сканирование ядра WordPress (/wp-includes)",
        content_type: "text/html; charset=utf-8",
        status_code: 200,
        decoy_body: "<html><body><!-- WordPress Canary --></body></html>",
    },
    StaticRuleDef {
        path_prefix: "/_next",
        category: "cve_react2shell_nextjs_trap",
        severity: "critical",
        description: "Сканирование Next.js / React Server Components (React2Shell CVE-2025-55182)",
        content_type: "application/json",
        status_code: 200,
        decoy_body: r#"{"canary":"nextjs_rsc_trap"}"#,
    },
    StaticRuleDef {
        path_prefix: "/cgi-bin",
        category: "cve_apache_cgi_trap",
        severity: "critical",
        description: "Сканирование CGI / Apache Path Traversal (CVE-2021-41773 / CVE-2021-42013)",
        content_type: "text/plain; charset=utf-8",
        status_code: 403,
        decoy_body: "Forbidden\n",
    },
    StaticRuleDef {
        path_prefix: "/remote/login",
        category: "cve_fortinet_vpn_trap",
        severity: "critical",
        description: "Сканирование Fortinet SSL-VPN (CVE-2024-21762 / CVE-2023-27997)",
        content_type: "text/html; charset=utf-8",
        status_code: 200,
        decoy_body: "<html><head><title>Please Login</title></head><body><!-- FortiGate Canary --></body></html>",
    },
    StaticRuleDef {
        path_prefix: "/dana-na",
        category: "cve_ivanti_vpn_trap",
        severity: "critical",
        description: "Сканирование Ivanti Connect Secure (CVE-2024-21887 / CVE-2025-0282)",
        content_type: "text/html; charset=utf-8",
        status_code: 200,
        decoy_body: "<html><head><title>Sign In</title></head><body><!-- Ivanti Canary --></body></html>",
    },
    StaticRuleDef {
        path_prefix: "/ssl-vpn",
        category: "cve_paloalto_vpn_trap",
        severity: "critical",
        description: "Сканирование Palo Alto GlobalProtect (CVE-2024-3400)",
        content_type: "text/xml; charset=utf-8",
        status_code: 200,
        decoy_body: "<response status=\"success\"/>",
    },
    StaticRuleDef {
        path_prefix: "/+cscoe+",
        category: "cve_cisco_asa_trap",
        severity: "critical",
        description: "Сканирование Cisco ASA/FTD WebVPN (/+CSCOE+/)",
        content_type: "text/html; charset=utf-8",
        status_code: 200,
        decoy_body: "<html><body><!-- Cisco WebVPN Canary --></body></html>",
    },
    StaticRuleDef {
        path_prefix: "/vpns",
        category: "cve_citrix_netscaler_trap",
        severity: "critical",
        description: "Сканирование Citrix NetScaler ADC/Gateway (/vpns/)",
        content_type: "text/html; charset=utf-8",
        status_code: 200,
        decoy_body: "<html><body><!-- NetScaler Canary --></body></html>",
    },
    StaticRuleDef {
        path_prefix: "/solr",
        category: "enterprise_cve_scanner_trap",
        severity: "high",
        description: "Сканирование Apache Solr (/solr/admin)",
        content_type: "application/json",
        status_code: 200,
        decoy_body: r#"{"responseHeader":{"status":0}}"#,
    },
    StaticRuleDef {
        path_prefix: "/geoserver",
        category: "enterprise_cve_scanner_trap",
        severity: "critical",
        description: "Сканирование GeoServer RCE (CVE-2024-36401)",
        content_type: "text/html; charset=utf-8",
        status_code: 200,
        decoy_body: "<html><body><!-- GeoServer Canary --></body></html>",
    },
    StaticRuleDef {
        path_prefix: "/boaform",
        category: "iot_router_exploit_trap",
        severity: "high",
        description: "Сканирование уязвимостей роутеров (/boaform)",
        content_type: "text/html; charset=utf-8",
        status_code: 200,
        decoy_body: "<html><body>OK</body></html>",
    },
    StaticRuleDef {
        path_prefix: "/autodiscover",
        category: "exchange_cve_scanner_trap",
        severity: "high",
        description: "Сканирование Microsoft Exchange / ProxyShell (/autodiscover)",
        content_type: "text/xml; charset=utf-8",
        status_code: 200,
        decoy_body: "<Autodiscover/>",
    },
    StaticRuleDef {
        path_prefix: "/owa",
        category: "exchange_cve_scanner_trap",
        severity: "high",
        description: "Сканирование Microsoft Exchange OWA (/owa)",
        content_type: "text/html; charset=utf-8",
        status_code: 200,
        decoy_body: "<html><body><!-- OWA Canary --></body></html>",
    },
    StaticRuleDef {
        path_prefix: "/server-status",
        category: "apache_status_trap",
        severity: "medium",
        description: "Сканирование Apache mod_status (/server-status)",
        content_type: "text/plain; charset=utf-8",
        status_code: 403,
        decoy_body: "Forbidden\n",
    },
    StaticRuleDef {
        path_prefix: "/manager/html",
        category: "tomcat_manager_trap",
        severity: "high",
        description: "Сканирование Apache Tomcat Manager (/manager/html)",
        content_type: "text/html; charset=utf-8",
        status_code: 401,
        decoy_body: "<html><body>401 Unauthorized</body></html>",
    },
];

struct DynamicMatchers {
    jndi: AhoCorasick,
    php_cgi_query: AhoCorasick,
    traversal: AhoCorasick,
}

fn dynamic_matchers() -> &'static DynamicMatchers {
    static MATCHERS: OnceLock<DynamicMatchers> = OnceLock::new();
    MATCHERS.get_or_init(|| {
        let build = |patterns: &[&str]| {
            AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .build(patterns)
                .expect("valid static aho-corasick patterns")
        };
        DynamicMatchers {
            jndi: build(&["${jndi:", "%24%7bjndi", "${lower:j"]),
            php_cgi_query: build(&[
                "allow_url_include",
                "auto_prepend_file",
                "invokefunction",
                "call_user_func_array",
                "%ad",
            ]),
            traversal: build(&[
                "../",
                "..%2f",
                "%2e%2e",
                "/etc/passwd",
                "/etc/shadow",
                "php://",
                "win.ini",
            ]),
        }
    })
}

/// Evaluates static path-prefix deception traps.
pub fn match_static(path: &str) -> Option<Rule> {
    let req_path = path.to_ascii_lowercase();
    for rule in DEFAULT_RULES {
        if req_path == rule.path_prefix
            || (req_path.starts_with(rule.path_prefix)
                && req_path.as_bytes().get(rule.path_prefix.len()) == Some(&b'/'))
        {
            return Some(rule.to_rule());
        }
        if rule.path_prefix == "/.env" && req_path.starts_with("/.env.") {
            return Some(rule.to_rule());
        }
    }
    None
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

/// Evaluates dynamic CVE exploit signatures using SIMD Aho-Corasick multi-pattern automatons.
pub fn match_dynamic(method: &Method, uri: &Uri, headers: &HeaderMap) -> Option<Rule> {
    let m = dynamic_matchers();
    let req_path = uri.path().to_ascii_lowercase();
    let raw_uri = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or(uri.path());
    let raw_query = uri.query().unwrap_or("");
    let raw_query_lower = raw_query.to_ascii_lowercase();

    // 1. Log4Shell / JNDI injection in URI or common headers (CVE-2021-44228)
    let jndi_hit = m.jndi.is_match(raw_uri)
        || m.jndi.is_match(header_str(headers, "user-agent"))
        || m.jndi.is_match(header_str(headers, "x-api-version"))
        || m.jndi.is_match(header_str(headers, "referer"))
        || m.jndi.is_match(header_str(headers, "x-forwarded-host"));
    if jndi_hit {
        return Some(Rule {
            path_prefix: uri.path().to_string(),
            category: "cve_log4shell_jndi_trap",
            severity: "critical",
            description: "Попытка эксплуатации Log4Shell / JNDI-инъекции (CVE-2021-44228)",
            content_type: "text/plain; charset=utf-8",
            status_code: StatusCode::OK.as_u16(),
            decoy_body: "OK\n".into(),
        });
    }

    // 2. React2Shell / Next.js RSC Server Action probe (CVE-2025-55182 / CVE-2025-66478)
    let has_next_action = !header_str(headers, "next-action").trim().is_empty();
    let has_post_rsc = *method == Method::POST
        && !header_str(headers, "rsc").trim().is_empty()
        && !req_path.starts_with("/api/v1/");
    if has_next_action || has_post_rsc {
        return Some(Rule {
            path_prefix: uri.path().to_string(),
            category: "cve_react2shell_rsc_trap",
            severity: "critical",
            description: "Попытка эксплуатации React2Shell / RSC Server Actions (CVE-2025-55182 / CVE-2025-66478)",
            content_type: "text/x-component",
            status_code: StatusCode::OK.as_u16(),
            decoy_body: "0:{\"canary\":\"react2shell_trap\"}\n".into(),
        });
    }

    // 3. PHP-CGI argument injection (CVE-2024-4577) / ThinkPHP RCE query probes
    if m.php_cgi_query.is_match(raw_query)
        || raw_query_lower.starts_with("-d+")
        || raw_query_lower.starts_with("-d%20")
        || raw_query_lower == "-s"
    {
        return Some(Rule {
            path_prefix: uri.path().to_string(),
            category: "cve_php_cgi_rce_trap",
            severity: "critical",
            description: "Попытка эксплуатации PHP-CGI / ThinkPHP RCE (CVE-2024-4577 / PHP2Shell)",
            content_type: "text/html; charset=utf-8",
            status_code: StatusCode::OK.as_u16(),
            decoy_body: "<html><body><!-- PHP-CGI Canary --></body></html>".into(),
        });
    }

    // 4. Path Traversal / LFI (CVE-2021-41773 / CVE-2021-42013)
    if m.traversal.is_match(raw_uri) {
        return Some(Rule {
            path_prefix: uri.path().to_string(),
            category: "cve_path_traversal_trap",
            severity: "critical",
            description: "Попытка Path Traversal / LFI-атаки (CVE-2021-41773 / /etc/passwd)",
            content_type: "text/plain; charset=utf-8",
            status_code: StatusCode::FORBIDDEN.as_u16(),
            decoy_body: "Forbidden\n".into(),
        });
    }

    // 5. PHP / legacy script probe (PHP2Shell CVE-2026-109618/109619), excluding Git web viewer paths
    let is_repo_view = req_path.contains("/src/")
        || req_path.contains("/raw/")
        || req_path.contains("/blob/")
        || req_path.contains("/blame/");
    if !is_repo_view {
        for ext in [".php", ".phtml", ".phar", ".asp", ".aspx", ".jsp"] {
            if req_path.ends_with(ext) || req_path.contains(&format!("{ext}/")) {
                return Some(Rule {
                    path_prefix: uri.path().to_string(),
                    category: "cve_php2shell_probe_trap",
                    severity: "high",
                    description: "Сканер PHP-уязвимостей / PHP2Shell (CVE-2026-109618, CVE-2026-109619)",
                    content_type: "text/html; charset=utf-8",
                    status_code: StatusCode::OK.as_u16(),
                    decoy_body: "<html><body><!-- PHP Canary Trap --></body></html>".into(),
                });
            }
        }
    }

    None
}

/// Evaluates static trap rules first, then dynamic CVE signatures.
pub fn match_request(method: &Method, uri: &Uri, headers: &HeaderMap) -> Option<Rule> {
    if let Some(r) = match_static(uri.path()) {
        return Some(r);
    }
    match_dynamic(method, uri, headers)
}

/// Helper for simulator scenarios to fetch a static rule by index.
pub fn static_rule(idx: usize) -> Option<Rule> {
    DEFAULT_RULES.get(idx).map(StaticRuleDef::to_rule)
}

/// Lists all dynamic and static traps for API/UI inspection.
pub fn list_summary() -> Vec<Summary> {
    let mut out = Vec::with_capacity(DEFAULT_RULES.len() + 5);
    out.extend_from_slice(&[
        Summary {
            path: "Header/URI ${jndi:...}",
            category: "cve_log4shell_jndi_trap",
            severity: "critical",
            description: "Log4Shell / JNDI-инъекция в URI, User-Agent, Referer, X-Api-Version (CVE-2021-44228)",
            status_code: 200,
            dynamic: true,
        },
        Summary {
            path: "Header Next-Action / POST Rsc",
            category: "cve_react2shell_rsc_trap",
            severity: "critical",
            description: "React2Shell / Next.js RSC Server Actions (CVE-2025-55182 / CVE-2025-66478)",
            status_code: 200,
            dynamic: true,
        },
        Summary {
            path: "Query allow_url_include / -d+ / %ad",
            category: "cve_php_cgi_rce_trap",
            severity: "critical",
            description: "PHP-CGI Argument Injection / ThinkPHP RCE (CVE-2024-4577)",
            status_code: 200,
            dynamic: true,
        },
        Summary {
            path: "URI ../ / %2e%2e / /etc/passwd / php://",
            category: "cve_path_traversal_trap",
            severity: "critical",
            description: "Path Traversal / LFI (CVE-2021-41773 / CVE-2021-42013)",
            status_code: 403,
            dynamic: true,
        },
        Summary {
            path: "*.php / *.phtml / *.phar / *.asp / *.jsp",
            category: "cve_php2shell_probe_trap",
            severity: "high",
            description: "Сканер PHP-уязвимостей / PHP2Shell (CVE-2026-109618, CVE-2026-109619)",
            status_code: 200,
            dynamic: true,
        },
    ]);

    for r in DEFAULT_RULES {
        out.push(Summary {
            path: r.path_prefix,
            category: r.category,
            severity: r.severity,
            description: r.description,
            status_code: r.status_code,
            dynamic: false,
        });
    }
    out
}
