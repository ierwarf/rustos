// SPDX-License-Identifier: MIT
//! Linux runtime access allowlist and runtime environment template registries.
//!
//! - **Owner:** `xtask::stage` owns staging of `linux-runtime-access.tsv` and `runtime-env.tsv`.
//! - **Boundary:** Linker configs (`/etc/ld.so.conf` and includes) and env templates are validated before emission.
//! - **Lifecycle:** Generated during staging before sealing the early-system closure.
//! - **Concurrency:** Single-threaded staging pass.
//! - **Failure:** Invalid env templates or init-scope placeholders fail staging immediately via `Result`.
//! - **Forbidden:** No emitting unparsed placeholders in init scope and no unbounded include cycles.
//! - **Evidence:** `tools/xtask/src/stage/tests.rs`.

use anyhow::{anyhow, bail};
use fs_err as fs;
use std::path::{Path, PathBuf};

use crate::Result;
use crate::config::Config;
use super::{
    DEFAULT_INIT_ENV, DEFAULT_RUNTIME_ASSET_DIRS, DEFAULT_RUNTIME_ASSET_FILES, DEFAULT_RUNTIME_ENV,
    DEFAULT_RUNTIME_LIBRARY_DIRS, DEFAULT_RUNTIME_LINKER_FILES, DEFAULT_RUNTIME_LINKER_INCLUDE_DIR,
    LINUX_RUNTIME_ACCESS_REGISTRY_PATH, RUNTIME_ENV_REGISTRY_PATH, registry_value,
    write_registry_lines,
};

pub(super) fn write_linux_runtime_access_registry(config: &Config) -> Result<()> {
    let mut policy = RuntimeAccessRegistry::default();
    for dir in DEFAULT_RUNTIME_LIBRARY_DIRS {
        policy.allow_dir(dir);
    }
    for file in DEFAULT_RUNTIME_LINKER_FILES {
        policy.allow_file(file);
    }
    policy.allow_dir(DEFAULT_RUNTIME_LINKER_INCLUDE_DIR);
    for dir in DEFAULT_RUNTIME_ASSET_DIRS {
        policy.allow_dir(dir);
    }
    for file in DEFAULT_RUNTIME_ASSET_FILES {
        policy.allow_file(file);
    }

    let mut visited = Vec::new();
    load_runtime_linker_config_file(
        &config.image_dir,
        "/etc/ld.so.conf",
        &mut policy,
        &mut visited,
    );

    let mut lines = Vec::new();
    for dir in policy.dirs {
        lines.push(format!("kind=dir\tpath={}", registry_value(&dir)?));
    }
    for file in policy.files {
        lines.push(format!("kind=file\tpath={}", registry_value(&file)?));
    }
    write_registry_lines(
        config.image_dir.join(LINUX_RUNTIME_ACCESS_REGISTRY_PATH),
        &lines,
    )
}

pub(super) fn write_runtime_env_registry(config: &Config) -> Result<()> {
    let mut lines = Vec::new();
    push_runtime_env_scope(&mut lines, "init", DEFAULT_INIT_ENV)?;
    push_runtime_env_scope(&mut lines, "runtime", DEFAULT_RUNTIME_ENV)?;
    write_registry_lines(config.image_dir.join(RUNTIME_ENV_REGISTRY_PATH), &lines)
}

pub(super) fn push_runtime_env_scope(
    lines: &mut Vec<String>,
    scope: &str,
    entries: &[(&str, &str)],
) -> Result<()> {
    for (key, value) in entries {
        // A malformed template would otherwise only surface as a failed launch
        // on the target: reject it at build time with the same grammar.
        let template = session_profile::Template::parse(value)
            .map_err(|error| anyhow!("runtime env {scope}/{key}={value:?}: {error}"))?;
        if scope == "init" && !template.is_literal() {
            bail!("runtime env {scope}/{key}={value:?}: placeholders are not allowed in the init scope");
        }
        lines.push(format!(
            "scope={}\tkey={}\tvalue={}",
            registry_value(scope)?,
            registry_value(key)?,
            registry_value(value)?,
        ));
    }
    Ok(())
}


#[derive(Default)]
struct RuntimeAccessRegistry {
    dirs: Vec<String>,
    files: Vec<String>,
}

impl RuntimeAccessRegistry {
    fn allow_dir(&mut self, path: &str) {
        let Some(path) = normalize_runtime_access_path(path) else {
            return;
        };
        push_unique_string(&mut self.dirs, path);
    }

    fn allow_file(&mut self, path: &str) {
        let Some(path) = normalize_runtime_access_path(path) else {
            return;
        };
        push_unique_string(&mut self.files, path);
    }
}

fn load_runtime_linker_config_file(
    image_dir: &Path,
    path: &str,
    policy: &mut RuntimeAccessRegistry,
    visited: &mut Vec<String>,
) {
    let Some(path) = normalize_runtime_access_path(path) else {
        return;
    };
    if visited.iter().any(|current| current == &path) {
        return;
    }
    visited.push(path.clone());
    policy.allow_file(path.as_str());

    let host_path = image_path_for_absolute(image_dir, path.as_str());
    let Ok(text) = fs::read_to_string(&host_path) else {
        return;
    };
    for raw_line in text.lines() {
        let line = strip_runtime_config_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(include_spec) = parse_runtime_config_include(line) {
            load_runtime_linker_config_include(image_dir, include_spec, policy, visited);
            continue;
        }
        policy.allow_dir(line);
    }
}

fn load_runtime_linker_config_include(
    image_dir: &Path,
    include_spec: &str,
    policy: &mut RuntimeAccessRegistry,
    visited: &mut Vec<String>,
) {
    let Some(include_path) = normalize_runtime_access_path(include_spec) else {
        return;
    };
    if !include_path.contains('*') {
        load_runtime_linker_config_file(image_dir, include_path.as_str(), policy, visited);
        return;
    }

    let (dir, pattern) = split_runtime_include_path(include_path.as_str());
    let host_dir = image_path_for_absolute(image_dir, dir);
    let Ok(entries) = fs::read_dir(&host_dir) else {
        return;
    };
    let mut names = entries
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect::<Vec<_>>();
    names.sort();
    for name in names {
        if !runtime_config_pattern_matches(pattern, name.as_str()) {
            continue;
        }
        let child = if dir == "/" {
            format!("/{name}")
        } else {
            format!("{dir}/{name}")
        };
        load_runtime_linker_config_file(image_dir, child.as_str(), policy, visited);
    }
}

fn image_path_for_absolute(image_dir: &Path, path: &str) -> PathBuf {
    image_dir.join(path.trim_start_matches('/'))
}

fn normalize_runtime_access_path(path: &str) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        return None;
    }

    let mut components = Vec::new();
    for component in trimmed.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            components.pop();
            continue;
        }
        components.push(component);
    }

    let mut normalized = String::from("/");
    for (index, component) in components.iter().enumerate() {
        if index != 0 {
            normalized.push('/');
        }
        normalized.push_str(component);
    }
    Some(normalized)
}

fn split_runtime_include_path(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("/", path))
}

fn strip_runtime_config_comment(line: &str) -> &str {
    line.split_once('#')
        .map(|(before, _)| before)
        .unwrap_or(line)
}

fn parse_runtime_config_include(line: &str) -> Option<&str> {
    let mut parts = line.split_whitespace();
    let directive = parts.next()?;
    if directive != "include" {
        return None;
    }
    parts.next()
}

fn runtime_config_pattern_matches(pattern: &str, text: &str) -> bool {
    let pattern = pattern.as_bytes();
    let text = text.as_bytes();
    let (mut p, mut t) = (0usize, 0usize);
    let mut star = None;
    let mut retry_t = 0usize;

    while t < text.len() {
        if p < pattern.len() && pattern[p] == text[t] {
            p += 1;
            t += 1;
            continue;
        }
        if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            p += 1;
            retry_t = t;
            continue;
        }
        if let Some(star_index) = star {
            p = star_index + 1;
            retry_t += 1;
            t = retry_t;
            continue;
        }
        return false;
    }

    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

fn push_unique_string(dest: &mut Vec<String>, value: String) {
    if dest.iter().any(|current| current == &value) {
        return;
    }
    dest.push(value);
}

