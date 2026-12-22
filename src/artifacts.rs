// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Caution-Commercial
//! Check the deployment image before building the EIF. Locksmith still verifies
//! the generation proof, certificate bindings and policy at recovery.
use dterror::{BoxError, CtxError, Location, ResultExt};
use keymaker_models::{
    generate_quorum::{GenerateQuorumBundle, GenerateQuorumResponse},
    v2::KeyIdentity,
};
use sequoia_openpgp::{
    parse::{PacketParser, PacketParserResult, Parse},
    Packet,
};
use std::{
    fs::{self, File},
    io::{BufReader, Read, Seek, SeekFrom},
    path::Path,
};

const BUNDLE: &str = "etc/caution/bundle.json";
const POLICY: &str = "etc/caution/keymaker-pcr-policy.json";
const SECRETS: &str = "etc/caution/secrets";
const WRONG_RECIPIENT: &str = "encrypted secret does not match the V2 application key";

enum Message {
    UnsupportedBundleProfile,
    Other(&'static str),
}

impl Message {
    fn as_str(&self) -> &'static str {
        match self {
            Self::UnsupportedBundleProfile => {
                "runtime does not support bundle profile hybrid-openpgp-v1"
            }
            Self::Other(text) => text,
        }
    }
}

impl From<&'static str> for Message {
    fn from(text: &'static str) -> Self {
        Self::Other(text)
    }
}

// Preserve the helper's existing Debug diagnostics, including the refusal text.
impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.as_str(), f)
    }
}

#[derive(Debug, thiserror::Error, CtxError)]
#[error("Locksmith artifact preflight failed: {} [{location}]", .message.as_str())]
pub(crate) struct Error {
    message: Message,
    #[location]
    location: Location,
    #[source]
    source: Option<BoxError>,
}

impl Error {
    pub(crate) fn is_unsupported_bundle_profile(&self) -> bool {
        matches!(self.message, Message::UnsupportedBundleProfile)
    }

    #[track_caller]
    fn invalid(message: impl Into<Message>) -> Self {
        Self {
            message: message.into(),
            location: std::panic::Location::caller(),
            source: None,
        }
    }
}

enum Bundle {
    ImportedV0,
    V1,
    V2(KeyIdentity),
}

fn read_bundle(mut reader: impl Read, commit: &str) -> Result<Bundle, Error> {
    // Read the nested tag before imposing V2 requirements. Use typed fields so
    // duplicate data/version keys cannot be normalized into a different profile.
    #[derive(serde::Deserialize)]
    struct Header {
        format: Option<String>,
        data: Option<Tag>,
    }
    #[derive(serde::Deserialize)]
    struct Tag {
        version: String,
    }

    let mut bytes = Vec::new();
    reader
        .read_to_end(&mut bytes)
        .with_context(ErrorCtx::new("read quorum bundle"))?;
    let header: Header =
        serde_json::from_slice(&bytes).with_context(ErrorCtx::new("parse quorum bundle JSON"))?;
    match header.data.as_ref().map(|data| data.version.as_str()) {
        Some("V2") => {
            if !crate::build::supports_hybrid_bundles(commit) {
                return Err(Error::invalid(Message::UnsupportedBundleProfile));
            }
            // Parse the original bytes with the same strict model as the receiver.
            let response: GenerateQuorumResponse = serde_json::from_slice(&bytes)
                .with_context(ErrorCtx::new("parse V2 quorum bundle"))?;
            let GenerateQuorumBundle::V2(data) = response.data else {
                return Err(Error::invalid("expected V2 quorum bundle"));
            };
            Ok(Bundle::V2(data.application_key))
        }
        None if header.format.as_deref() == Some("ImportedV0") => Ok(Bundle::ImportedV0),
        // Untagged inputs do not get the legacy policy exemption.
        None | Some("V1") => Ok(Bundle::V1),
        Some(_) => Err(Error::invalid("unsupported quorum bundle version")),
    }
}

fn check_secret(reader: impl Read + Send + Sync, key: &KeyIdentity) -> Result<(), Error> {
    // Only walk top-level packets. next() skips the encrypted body without
    // buffering or decrypting it. matches_pkesk checks v3, named KeyID, algorithm
    // and the clear AES-256 octet of an algorithm-35 PKESK.
    let PacketParserResult::Some(first) =
        PacketParser::from_reader(reader).with_context(ErrorCtx::new("parse encrypted secret"))?
    else {
        return Err(Error::invalid(WRONG_RECIPIENT));
    };
    let (Packet::PKESK(pkesk), PacketParserResult::Some(second)) = first
        .next()
        .with_context(ErrorCtx::new("parse encrypted secret"))?
    else {
        return Err(Error::invalid(WRONG_RECIPIENT));
    };
    if !key.matches_pkesk(&pkesk) {
        return Err(Error::invalid(WRONG_RECIPIENT));
    }
    let (Packet::SEIP(seip), PacketParserResult::EOF(end)) = second
        .next()
        .with_context(ErrorCtx::new("parse encrypted secret"))?
    else {
        return Err(Error::invalid(WRONG_RECIPIENT));
    };
    if seip.version() != 1 {
        return Err(Error::invalid(WRONG_RECIPIENT));
    }
    // An ASCII armor boundary can end the packet stream before the file ends.
    for byte in BufReader::new(end.into_reader()).bytes() {
        if !byte
            .with_context(ErrorCtx::new("read encrypted secret"))?
            .is_ascii_whitespace()
        {
            return Err(Error::invalid(WRONG_RECIPIENT));
        }
    }
    Ok(())
}

fn required_inputs(
    bundle: Option<Bundle>,
    policy: bool,
    has_secret: bool,
) -> Result<Option<KeyIdentity>, Error> {
    let bundle = bundle.ok_or_else(|| {
        Error::invalid("include non-empty /etc/caution/bundle.json in the application image")
    })?;
    if !matches!(bundle, Bundle::ImportedV0) && !policy {
        return Err(Error::invalid(
            "include non-empty /etc/caution/keymaker-pcr-policy.json in the application image",
        ));
    }
    if !has_secret {
        return Err(Error::invalid(
            "include an encrypted /etc/caution/secrets/*.asc artifact in the application image",
        ));
    }
    Ok(match bundle {
        Bundle::V2(key) => Some(key),
        Bundle::V1 | Bundle::ImportedV0 => None,
    })
}

fn is_asc(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "asc")
}

fn check_tar(mut file: File, commit: &str) -> Result<(), Error> {
    let mut bundle = None;
    let mut policy = false;
    let mut secrets = Vec::new();
    let mut invalid_secret = false;
    // Tar order is arbitrary. Keep offsets only for regular (contiguous)
    // files, then stream each V2 secret from the same file descriptor.
    let mut archive = tar::Archive::new(&mut file);
    for entry in archive
        .entries_with_seek()
        .with_context(ErrorCtx::new("read application tar"))?
    {
        let mut entry = entry.with_context(ErrorCtx::new("read artifact entry"))?;
        let path = entry
            .path()
            .with_context(ErrorCtx::new("read artifact path"))?;
        let path = path.strip_prefix("./").unwrap_or(&path);
        let regular = entry.header().entry_type().is_file() && entry.size() > 0;
        if path == Path::new(BUNDLE) && regular {
            if bundle.is_some() {
                return Err(Error::invalid("duplicate quorum bundle in application tar"));
            }
            bundle = Some(read_bundle(&mut entry, commit)?);
        } else if path == Path::new(POLICY) && regular {
            policy = true;
        } else if path.parent() == Some(Path::new(SECRETS)) && is_asc(path) {
            if regular {
                secrets.push((entry.raw_file_position(), entry.size()));
            } else {
                invalid_secret = true;
            }
        }
    }
    if let Some(key) = required_inputs(bundle, policy, !secrets.is_empty())? {
        if invalid_secret {
            return Err(Error::invalid(WRONG_RECIPIENT));
        }
        for (offset, len) in secrets {
            file.seek(SeekFrom::Start(offset))
                .with_context(ErrorCtx::new("seek to encrypted secret"))?;
            check_secret((&mut file).take(len), &key)?;
        }
    }
    Ok(())
}

pub(crate) fn check(root: &Path, locksmith_commit: &str) -> Result<(), Error> {
    if root.is_file()
        && root
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("tar"))
    {
        let file = File::open(root).with_context(ErrorCtx::new("open application tar"))?;
        return check_tar(file, locksmith_commit);
    }
    let nonempty =
        |path: &Path| fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() > 0);
    let path = root.join(BUNDLE);
    let bundle = if nonempty(&path) {
        let file = File::open(path).with_context(ErrorCtx::new("open quorum bundle"))?;
        Some(read_bundle(file, locksmith_commit)?)
    } else {
        None
    };
    let mut secrets = Vec::new();
    let mut invalid_secret = false;
    if let Ok(entries) = fs::read_dir(root.join(SECRETS)) {
        for entry in entries {
            let entry = entry.with_context(ErrorCtx::new("read encrypted secret artifact"))?;
            let path = entry.path();
            if is_asc(&path) {
                if nonempty(&path) {
                    secrets.push(path);
                } else {
                    invalid_secret = true;
                }
            }
        }
    }
    if let Some(key) = required_inputs(bundle, nonempty(&root.join(POLICY)), !secrets.is_empty())? {
        if invalid_secret {
            return Err(Error::invalid(WRONG_RECIPIENT));
        }
        for path in secrets {
            check_secret(
                File::open(path).with_context(ErrorCtx::new("open encrypted secret"))?,
                &key,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::DEFAULT_LOCKSMITH_COMMIT;

    const IMPORTED_V0: &str = include_str!("../tests/fixtures/imported-v0.json");
    // Only the format matters to preflight; V1 proof verification stays in Locksmith.
    const V1: &str = r#"{"data":{"version":"V1"},"necroproof":[]}"#;
    // Synthetic 2-of-2 bundle with two hybrid holders, public certificates only. Generated
    // outside this repository with Locksmith ae074e4's V2 writer and test fixtures; Keyfork
    // 6f1b0f0's derive_hybrid_v1 derived the application certificate from the test seed.
    // Locksmith's V2 loader accepts it in unsafe test builds only: the proof is the V2 nonce,
    // not attestation evidence. V2_SECRET is encrypted to the bundle's application key.
    const V2: &[u8] = include_bytes!("../tests/fixtures/v2-bundle.json");
    const V2_SECRET: &[u8] = include_bytes!("../tests/fixtures/v2-secret.asc");
    // Synthetic 2-of-2 bundle with a hybrid PGP holder and a passkey holder (certified by a
    // throwaway CA, software passkey), and a secret encrypted to its application key. To
    // regenerate, add a temporary test to `mod v2_bundles` in a copy of Locksmith eda9278's
    // crates/locksmith/src/release/tests.rs that:
    //   1. takes `setup()`, `fixtures::hybrid_holder()` and
    //      `certified_v2_holder(&setup.ca, 0, CONFIGURED)`;
    //   2. derives the application certificate as `fixtures::application()` does, but for
    //      `ApplicationScope::Organization { organization_id: ORG_ID }`;
    //   3. builds `fixtures::bundle`, sets `application_scope = SCOPE` and calls
    //      `label_passkey` on holder 1;
    //   4. requires `requester_check`, `admit` and `fixtures::load_for_test` to accept it;
    //   5. writes `fixtures::proof(data)` as JSON, and an armored AES-256, SEIPv1 message
    //      for the application certificate's ML-KEM-768+X25519 subkey.
    // Run it with CAUTION_UNSAFE_KEY_SERVICE_E2E=1 and
    // `cargo test -p locksmith --features unsafe-e2e --lib <name>`. As above, the proof is
    // the V2 nonce, which Locksmith accepts in unsafe test builds only.
    const V2_PASSKEY: &[u8] = include_bytes!("../tests/fixtures/v2-passkey-bundle.json");
    const V2_PASSKEY_SECRET: &[u8] = include_bytes!("../tests/fixtures/v2-passkey-secret.asc");
    /// The V2 pin before passkey holders: recorded deployments still reproduce with it.
    const PGP_ONLY_REV: &str = "614d831b95062904ebe8443bab9281d572133153";
    // From Locksmith's locksmith-oneshot test v1_unchanged, with the same test seed.
    const V1_SECRET: &[u8] = include_bytes!("../tests/fixtures/v1-secret.asc");

    fn assert_directory_and_tar(root: &Path, expected_error: Option<&str>) {
        assert_preflight(root, DEFAULT_LOCKSMITH_COMMIT, expected_error);
    }

    fn assert_preflight(root: &Path, commit: &str, expected_error: Option<&str>) {
        let tar = tempfile::NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(tar.reopen().unwrap());
        builder.append_dir_all(".", root).unwrap();
        builder.finish().unwrap();
        for path in [root, tar.path()] {
            match expected_error {
                Some(message) => {
                    assert_eq!(check(path, commit).unwrap_err().message.as_str(), message)
                }
                None => check(path, commit).unwrap(),
            }
        }
    }

    fn v2_image() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let caution = dir.path().join("etc/caution");
        std::fs::create_dir_all(caution.join("secrets")).unwrap();
        std::fs::write(caution.join("secrets/FIRST.asc"), V2_SECRET).unwrap();
        std::fs::write(caution.join("bundle.json"), V2).unwrap();
        std::fs::write(caution.join("keymaker-pcr-policy.json"), b"policy").unwrap();
        dir
    }

    #[test]
    fn v2_bundle_with_old_runtime_rejected() {
        let dir = v2_image();
        for revision in [
            PGP_ONLY_REV,
            "ab0d2160017dc22860ef0968aa7883cd2c509d11",
            "ffffffffffffffffffffffffffffffffffffffff",
            &DEFAULT_LOCKSMITH_COMMIT[..7],
            "main",
        ] {
            assert_preflight(
                dir.path(),
                revision,
                Some("runtime does not support bundle profile hybrid-openpgp-v1"),
            );
        }
    }

    #[test]
    fn v2_passkey_holder_needs_a_runtime_that_reads_it() {
        let response: GenerateQuorumResponse = serde_json::from_slice(V2_PASSKEY).unwrap();
        let GenerateQuorumBundle::V2(data) = response.data else {
            panic!("expected a V2 bundle");
        };
        assert!(matches!(
            data.keyring[1],
            keymaker_models::v2::Holder::WebAuthn { .. }
        ));

        let dir = v2_image();
        fs::write(dir.path().join(BUNDLE), V2_PASSKEY).unwrap();
        fs::write(
            dir.path().join("etc/caution/secrets/FIRST.asc"),
            V2_PASSKEY_SECRET,
        )
        .unwrap();
        assert_directory_and_tar(dir.path(), None);
        assert_preflight(
            dir.path(),
            PGP_ONLY_REV,
            Some("runtime does not support bundle profile hybrid-openpgp-v1"),
        );
    }

    #[test]
    fn v1_bundle_passes_on_both_v2_pins() {
        let dir = v2_image();
        fs::write(dir.path().join(BUNDLE), V1).unwrap();
        for revision in [PGP_ONLY_REV, DEFAULT_LOCKSMITH_COMMIT] {
            assert_preflight(dir.path(), revision, None);
        }
    }

    #[test]
    fn missing_artifact_message_unchanged() {
        let dir = v2_image();
        std::fs::remove_file(dir.path().join("etc/caution/secrets/FIRST.asc")).unwrap();
        assert_directory_and_tar(
            dir.path(),
            Some(
                "include an encrypted /etc/caution/secrets/*.asc artifact in the application image",
            ),
        );
        std::fs::remove_file(dir.path().join("etc/caution/keymaker-pcr-policy.json")).unwrap();
        assert_directory_and_tar(
            dir.path(),
            Some(
                "include non-empty /etc/caution/keymaker-pcr-policy.json in the application image",
            ),
        );
        std::fs::remove_file(dir.path().join("etc/caution/bundle.json")).unwrap();
        assert_directory_and_tar(
            dir.path(),
            Some("include non-empty /etc/caution/bundle.json in the application image"),
        );
    }

    #[test]
    fn asc_recipients_must_match_bundle() {
        let dir = v2_image();
        assert_directory_and_tar(dir.path(), None);
        let second = dir.path().join("etc/caution/secrets/SECOND.asc");
        std::fs::write(&second, V1_SECRET).unwrap();
        assert_directory_and_tar(
            dir.path(),
            Some("encrypted secret does not match the V2 application key"),
        );
        std::fs::write(&second, V2_SECRET).unwrap();
        assert_directory_and_tar(dir.path(), None);
    }

    #[test]
    fn v2_rejects_hidden_wrong_and_extra_recipients() {
        use sequoia_openpgp::{packet::PKESK, serialize::SerializeInto, KeyID, PacketPile};

        let dir = v2_image();
        let path = dir.path().join("etc/caution/secrets/FIRST.asc");
        let packets = PacketPile::from_bytes(V2_SECRET).unwrap();
        let mut packets: Vec<_> = packets.into_children().collect();
        let original = packets[0].clone();
        for id in [None, Some(KeyID::from(1234u64))] {
            let Packet::PKESK(PKESK::V3(ref mut pkesk)) = packets[0] else {
                panic!("expected a v3 PKESK");
            };
            pkesk.set_recipient(id);
            fs::write(&path, PacketPile::from(packets.clone()).to_vec().unwrap()).unwrap();
            assert_directory_and_tar(dir.path(), Some(WRONG_RECIPIENT));
        }
        packets.insert(0, original);
        fs::write(&path, PacketPile::from(packets).to_vec().unwrap()).unwrap();
        assert_directory_and_tar(dir.path(), Some(WRONG_RECIPIENT));
        fs::write(&path, [V2_SECRET, V1_SECRET].concat()).unwrap();
        assert_directory_and_tar(dir.path(), Some(WRONG_RECIPIENT));
    }

    #[test]
    fn malformed_or_unknown_bundle_never_downgrades() {
        let dir = v2_image();
        let original = std::str::from_utf8(V2).unwrap();
        for (bad, message) in [
            (
                original.replace("\"V2\"", "\"V3\""),
                "unsupported quorum bundle version",
            ),
            (
                original.replace("\"V2\"", "\"V2\",\"version\":\"V1\""),
                "parse quorum bundle JSON",
            ),
            (
                original.replace("hybrid-openpgp-v1", "unknown"),
                "parse V2 quorum bundle",
            ),
        ] {
            assert_ne!(bad, original);
            fs::write(dir.path().join(BUNDLE), bad).unwrap();
            assert_directory_and_tar(dir.path(), Some(message));
        }
    }

    #[test]
    fn tar_checks_secrets_before_the_bundle_in_archive_order() {
        let dir = v2_image();
        let tar = tempfile::NamedTempFile::with_suffix(".tar").unwrap();
        let mut builder = tar::Builder::new(tar.reopen().unwrap());
        fs::write(dir.path().join("etc/caution/secrets/SECOND.asc"), V1_SECRET).unwrap();
        for path in [
            "etc/caution/secrets/FIRST.asc",
            "etc/caution/secrets/SECOND.asc",
            POLICY,
            BUNDLE,
        ] {
            builder
                .append_path_with_name(dir.path().join(path), path)
                .unwrap();
        }
        builder.finish().unwrap();
        assert_eq!(
            check(tar.path(), DEFAULT_LOCKSMITH_COMMIT)
                .unwrap_err()
                .message
                .as_str(),
            WRONG_RECIPIENT
        );
    }

    #[test]
    fn v1_requires_policy_in_directory_and_tar() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("etc/caution/secrets")).unwrap();
        std::fs::write(dir.path().join("etc/caution/bundle.json"), V1).unwrap();
        std::fs::write(
            dir.path().join("etc/caution/secrets/TEST.asc"),
            b"encrypted",
        )
        .unwrap();
        let policy = dir.path().join("etc/caution/keymaker-pcr-policy.json");
        for contents in [None, Some("")] {
            if let Some(contents) = contents {
                std::fs::write(&policy, contents).unwrap();
            }
            assert_directory_and_tar(
                dir.path(),
                Some("include non-empty /etc/caution/keymaker-pcr-policy.json in the application image"),
            );
        }
        std::fs::write(&policy, b"policy").unwrap();
        assert_directory_and_tar(dir.path(), None);
    }

    #[test]
    fn imported_v0_requires_bundle_and_ciphertext_but_no_policy() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("etc/caution/secrets")).unwrap();
        let bundle = dir.path().join("etc/caution/bundle.json");
        for contents in [None, Some("")] {
            if let Some(contents) = contents {
                std::fs::write(&bundle, contents).unwrap();
            }
            assert_directory_and_tar(
                dir.path(),
                Some("include non-empty /etc/caution/bundle.json in the application image"),
            );
        }
        std::fs::write(&bundle, IMPORTED_V0).unwrap();
        let ciphertext = dir.path().join("etc/caution/secrets/TEST.asc");
        for contents in [None, Some("")] {
            if let Some(contents) = contents {
                std::fs::write(&ciphertext, contents).unwrap();
            }
            assert_directory_and_tar(
                dir.path(),
                Some("include an encrypted /etc/caution/secrets/*.asc artifact in the application image"),
            );
        }
        std::fs::write(&ciphertext, b"encrypted").unwrap();
        assert_directory_and_tar(dir.path(), None);
    }

    #[test]
    fn invalid_or_other_formats_do_not_gain_legacy_exemption() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("etc/caution/secrets")).unwrap();
        std::fs::write(
            dir.path().join("etc/caution/secrets/TEST.asc"),
            b"encrypted",
        )
        .unwrap();
        let bundle = dir.path().join("etc/caution/bundle.json");
        std::fs::write(&bundle, "{invalid").unwrap();
        assert_directory_and_tar(dir.path(), Some("parse quorum bundle JSON"));
        let imported: serde_json::Value = serde_json::from_str(IMPORTED_V0).unwrap();
        for text in [
            V1.to_owned(),
            serde_json::to_string(&imported["original"]).unwrap(),
            r#"{"format":"ImportedV1"}"#.to_owned(),
        ] {
            std::fs::write(&bundle, text).unwrap();
            assert_directory_and_tar(
                dir.path(),
                Some("include non-empty /etc/caution/keymaker-pcr-policy.json in the application image"),
            );
        }
    }
}
