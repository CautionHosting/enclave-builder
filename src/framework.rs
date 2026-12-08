// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Resolve inputs only within the selected historical or self-contained source tree.

use dterror::ResultExt;
use std::path::{Path, PathBuf};

const LAYOUT_MARKER: &str = "builder-layout-v1";

/// Failure to recognize or read the selected framework source layout.
#[non_exhaustive]
#[derive(Debug, thiserror::Error, dterror::CtxError)]
pub(crate) enum LayoutError {
    #[error("could not read selected builder layout marker '{path}' [{location}]")]
    ReadMarker {
        #[context(borrow = Path)]
        path: PathBuf,
        #[location]
        location: dterror::Location,
        #[source]
        source: dterror::BoxError,
    },
    #[error("invalid selected builder layout marker '{path}', expected a regular version 1 file [{location}]")]
    InvalidMarker {
        path: PathBuf,
        location: dterror::Location,
    },
    #[error("ambiguous selected framework layout at '{path}', both root and nested markers exist [{location}]")]
    AmbiguousLayout {
        path: PathBuf,
        location: dterror::Location,
    },
    #[error("unrecognized selected framework templates directory '{path}' [{location}]")]
    UnrecognizedTemplates {
        path: PathBuf,
        location: dterror::Location,
    },
    #[error("could not inspect selected framework templates directory '{path}' [{location}]")]
    InspectTemplates {
        #[context(borrow = Path)]
        path: PathBuf,
        #[location]
        location: dterror::Location,
        #[source]
        source: dterror::BoxError,
    },
    #[error("selected framework templates path '{path}' is not a directory [{location}]")]
    InvalidTemplates {
        path: PathBuf,
        location: dterror::Location,
    },
}

#[tracing::instrument(skip_all, err)]
fn has_layout_marker(builder: &Path) -> Result<bool, LayoutError> {
    use LayoutErrorCtx as Ctx;
    let path = builder.join(LAYOUT_MARKER);
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).with_context(Ctx::read_marker(&path)),
    };
    if !metadata.file_type().is_file() {
        return Err(LayoutError::InvalidMarker {
            path,
            location: std::panic::Location::caller(),
        });
    }
    let contents = std::fs::read(&path).with_context(Ctx::read_marker(&path))?;
    if contents != b"1\n" {
        return Err(LayoutError::InvalidMarker {
            path,
            location: std::panic::Location::caller(),
        });
    }
    Ok(true)
}

/// Locate templates in a selected archive, without consulting the compiler's sources.
///
/// A root marker identifies a standalone archive. Otherwise the archive must be a
/// platform tree, whose nested builder may carry the same marker. A present marker
/// is authoritative even when its selected templates are missing. Markers at both
/// locations are ambiguous and rejected.
#[tracing::instrument(skip_all, err)]
pub(crate) fn resolve_templates(selected_root: &Path) -> Result<PathBuf, LayoutError> {
    use LayoutErrorCtx as Ctx;
    let builder = selected_root.join("src/enclave-builder");
    let standalone = has_layout_marker(selected_root)?;
    let nested = has_layout_marker(&builder)?;
    if standalone && nested {
        return Err(LayoutError::AmbiguousLayout {
            path: selected_root.to_owned(),
            location: std::panic::Location::caller(),
        });
    }
    let templates = if standalone {
        selected_root.join("templates")
    } else {
        builder.join("templates")
    };
    let metadata =
        std::fs::metadata(&templates).with_context(Ctx::inspect_templates(&templates))?;
    if !metadata.is_dir() {
        return Err(LayoutError::InvalidTemplates {
            path: templates,
            location: std::panic::Location::caller(),
        });
    }
    Ok(templates)
}

/// Canonical input roots belonging to the selected templates, never another checkout.
#[derive(Debug)]
pub(crate) struct SelectedSources {
    root: PathBuf,
    templates: PathBuf,
    bundled: bool,
}

impl SelectedSources {
    /// Check the selected parent marker even for custom template directory names.
    /// Unmarked canonical inputs require the exact historical platform layout.
    #[tracing::instrument(skip_all, err)]
    pub(crate) fn from_templates(templates: &Path) -> Result<Self, LayoutError> {
        if let Some(builder) = templates.parent() {
            if has_layout_marker(builder)? {
                return Ok(Self {
                    root: builder.to_owned(),
                    templates: templates.to_owned(),
                    bundled: true,
                });
            }
        }
        if let Some(root) = templates
            .ancestors()
            .nth(3)
            .filter(|_| templates.ends_with("src/enclave-builder/templates"))
        {
            return Ok(Self {
                root: root.to_owned(),
                templates: templates.to_owned(),
                bundled: false,
            });
        }
        Err(LayoutError::UnrecognizedTemplates {
            path: templates.to_owned(),
            location: std::panic::Location::caller(),
        })
    }

    /// Resolve an existing component recipe's platform-relative path.
    pub(crate) fn recipe_path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    /// Resolve TAP sources, retaining the template-local historical inline layout.
    pub(crate) fn tap_source(&self, inline_subdir: &str) -> PathBuf {
        if self.bundled {
            self.root.join("src/tap-framer")
        } else if inline_subdir == "tap-framer" {
            self.templates.join("tap-framer")
        } else {
            self.templates.join("../../tap-framer")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_templates(root: &Path, standalone: bool, modern: bool) -> PathBuf {
        let builder = if standalone {
            root.to_owned()
        } else {
            root.join("src/enclave-builder")
        };
        let templates = builder.join("templates");
        std::fs::create_dir_all(&templates).unwrap();
        if modern {
            std::fs::write(builder.join(LAYOUT_MARKER), b"1\n").unwrap();
        }
        templates
    }

    #[test]
    fn resolves_modern_standalone_nested_and_historical_archives() {
        for (standalone, modern) in [(true, true), (false, true), (false, false)] {
            let dir = tempfile::tempdir().unwrap();
            let selected = dir.path().join("selected-archive");
            let templates = create_templates(&selected, standalone, modern);
            assert_eq!(resolve_templates(&selected).unwrap(), templates);
            let sources = SelectedSources::from_templates(&templates).unwrap();
            let root = if modern {
                templates.parent().unwrap()
            } else {
                &selected
            };
            assert_eq!(
                sources.recipe_path("containerfiles/recipe"),
                root.join("containerfiles/recipe")
            );
            assert_eq!(sources.bundled, modern);
        }
    }

    #[test]
    fn malformed_marker_never_falls_back_to_historical_layout() {
        for standalone in [true, false] {
            for marker in [b"".as_slice(), b"1", b"2\n", b"1\n\n"] {
                let dir = tempfile::tempdir().unwrap();
                let templates = create_templates(dir.path(), standalone, true);
                let path = templates.parent().unwrap().join(LAYOUT_MARKER);
                std::fs::write(&path, marker).unwrap();
                assert!(
                    matches!(resolve_templates(dir.path()), Err(LayoutError::InvalidMarker { path: actual, .. }) if actual == path)
                );
                assert!(matches!(
                    SelectedSources::from_templates(&templates),
                    Err(LayoutError::InvalidMarker { .. })
                ));
            }
        }
    }

    #[test]
    fn standalone_marker_requires_its_own_templates_despite_nested_copy() {
        let dir = tempfile::tempdir().unwrap();
        create_templates(dir.path(), false, false);
        std::fs::write(dir.path().join(LAYOUT_MARKER), b"1\n").unwrap();
        assert!(
            matches!(resolve_templates(dir.path()), Err(LayoutError::InspectTemplates { path, .. }) if path == dir.path().join("templates"))
        );
    }

    #[test]
    fn root_and_nested_markers_are_ambiguous() {
        let dir = tempfile::tempdir().unwrap();
        create_templates(dir.path(), false, true);
        create_templates(dir.path(), true, true);
        assert!(matches!(
            resolve_templates(dir.path()),
            Err(LayoutError::AmbiguousLayout { path, .. }) if path == dir.path()
        ));
    }

    #[test]
    fn marker_must_be_regular_not_directory_symlink_or_dangling_symlink() {
        for standalone in [true, false] {
            for kind in ["directory", "symlink", "dangling-symlink"] {
                let dir = tempfile::tempdir().unwrap();
                let templates = create_templates(dir.path(), standalone, false);
                let marker = templates.parent().unwrap().join(LAYOUT_MARKER);
                match kind {
                    "directory" => std::fs::create_dir(&marker).unwrap(),
                    "symlink" => {
                        let target = dir.path().join("marker-target");
                        std::fs::write(&target, b"1\n").unwrap();
                        std::os::unix::fs::symlink(target, &marker).unwrap();
                    }
                    "dangling-symlink" => {
                        std::os::unix::fs::symlink(dir.path().join("absent"), &marker).unwrap();
                    }
                    _ => unreachable!("fixture kind is drawn from the fixed list"),
                }
                assert!(matches!(
                    resolve_templates(dir.path()),
                    Err(LayoutError::InvalidMarker { path, .. }) if path == marker
                ));
                assert!(matches!(
                    SelectedSources::from_templates(&templates),
                    Err(LayoutError::InvalidMarker { path, .. }) if path == marker
                ));
            }
        }
    }

    #[test]
    fn custom_templates_directory_still_checks_selected_parent_marker() {
        let dir = tempfile::tempdir().unwrap();
        let templates = dir.path().join("historical-templates");
        std::fs::create_dir_all(&templates).unwrap();
        let marker = dir.path().join(LAYOUT_MARKER);
        std::fs::write(&marker, b"2\n").unwrap();
        assert!(matches!(
            SelectedSources::from_templates(&templates),
            Err(LayoutError::InvalidMarker { .. })
        ));
        std::fs::write(&marker, b"1\n").unwrap();
        assert_eq!(
            SelectedSources::from_templates(&templates)
                .unwrap()
                .tap_source("tap-framer"),
            dir.path().join("src/tap-framer")
        );
    }

    #[test]
    fn unmarked_standalone_templates_never_use_unrelated_parent() {
        let dir = tempfile::tempdir().unwrap();
        let templates = create_templates(dir.path(), true, false);
        assert!(matches!(
            SelectedSources::from_templates(&templates),
            Err(LayoutError::UnrecognizedTemplates { .. })
        ));
        assert!(resolve_templates(dir.path()).is_err());
    }
}
