use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chacha20poly1305::aead::rand_core::RngCore;
use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const VAULT_VERSION: u32 = 2;
const VAULT_KDF_ID: &str = "argon2id-19m-2t-1p";
const VAULT_CIPHER_ID: &str = "chacha20poly1305";
const O_NOFOLLOW: i32 = 0x20000;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("aucun répertoire privé de configuration disponible (définir SYSAUDIT_CONFIG_DIR, XDG_CONFIG_HOME ou HOME)")]
    NoPrivateDir,
    #[error("version de coffre-fort non supportée: v{0}")]
    UnsupportedVersion(u32),
    #[error("en-tête de coffre-fort invalide: {0}")]
    InvalidHeader(String),
    #[error("erreur IO coffre-fort: {0}")]
    Io(#[from] std::io::Error),
    #[error("erreur JSON coffre-fort: {0}")]
    Json(#[from] serde_json::Error),
    #[error("erreur dérivation Argon2id: {0}")]
    Kdf(String),
    #[error("échec déchiffrement AEAD (phrase secrète incorrecte ou fichier altéré)")]
    AuthFailed,
    #[error("données base64 invalides dans le coffre-fort")]
    InvalidEncoding,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VaultSecrets {
    pub provider: String,
    pub model: String,
    pub api_keys: BTreeMap<String, String>,
    pub custom_endpoint: Option<String>,
}

impl Zeroize for VaultSecrets {
    fn zeroize(&mut self) {
        self.provider.zeroize();
        self.model.zeroize();
        for val in self.api_keys.values_mut() {
            val.zeroize();
        }
        self.api_keys.clear();
        self.custom_endpoint.zeroize();
    }
}

impl Drop for VaultSecrets {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VaultSecrets {}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedVaultFile {
    version: u32,
    kdf: String,
    cipher: String,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

pub struct AeadVault;

impl AeadVault {
    pub fn try_default_path() -> Result<PathBuf, VaultError> {
        if let Ok(cfg_dir) = std::env::var("SYSAUDIT_CONFIG_DIR") {
            let trimmed = cfg_dir.trim();
            if !trimmed.is_empty() {
                return Ok(PathBuf::from(trimmed).join("vault.v2.json"));
            }
        }
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            let trimmed = xdg.trim();
            if !trimmed.is_empty() {
                return Ok(PathBuf::from(trimmed).join("sysaudit").join("vault.v2.json"));
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let trimmed = home.trim();
            if !trimmed.is_empty() {
                return Ok(PathBuf::from(trimmed).join(".config/sysaudit/vault.v2.json"));
            }
        }
        Err(VaultError::NoPrivateDir)
    }

    pub fn default_path() -> PathBuf {
        Self::try_default_path().unwrap_or_default()
    }

    fn header_aad(version: u32, kdf: &str, cipher: &str) -> Vec<u8> {
        format!("sysaudit-vault|v={}|kdf={}|cipher={}", version, kdf, cipher).into_bytes()
    }

    fn derive_key(passphrase: &str, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let params = Params::new(19_456, 2, 1, Some(32))
            .map_err(|e| VaultError::Kdf(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = Zeroizing::new([0u8; 32]);
        argon2
            .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
            .map_err(|e| VaultError::Kdf(e.to_string()))?;
        Ok(key)
    }

    /// Chiffre les secrets en mémoire avec Argon2id + ChaCha20-Poly1305 et écrit en mode 0600 (écriture atomique).
    pub fn save(path: &Path, passphrase: &str, secrets: &VaultSecrets) -> Result<(), VaultError> {
        if path.as_os_str().is_empty() {
            return Err(VaultError::NoPrivateDir);
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }

        let plaintext = Zeroizing::new(serde_json::to_vec(secrets)?);
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);

        let key = Self::derive_key(passphrase, &salt)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*key));
        let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
        let aad = Self::header_aad(VAULT_VERSION, VAULT_KDF_ID, VAULT_CIPHER_ID);

        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext.as_ref(),
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::AuthFailed)?;

        let envelope = EncryptedVaultFile {
            version: VAULT_VERSION,
            kdf: VAULT_KDF_ID.to_string(),
            cipher: VAULT_CIPHER_ID.to_string(),
            salt_b64: B64.encode(salt),
            nonce_b64: B64.encode(nonce),
            ciphertext_b64: B64.encode(ciphertext),
        };

        let serialized = serde_json::to_string_pretty(&envelope)?;
        let tmp_path = path.with_extension(format!(
            "v2.{}.{:08x}.tmp",
            std::process::id(),
            OsRng.next_u32()
        ));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(&tmp_path)?;
        if let Err(e) = f
            .write_all(serialized.as_bytes())
            .and_then(|_| f.sync_all())
        {
            drop(f);
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        Ok(())
    }

    /// Déchiffre et vérifie l'intégrité AEAD du coffre-fort.
    pub fn load(path: &Path, passphrase: &str) -> Result<VaultSecrets, VaultError> {
        if path.as_os_str().is_empty() {
            return Err(VaultError::NoPrivateDir);
        }
        let raw = fs::read_to_string(path)?;
        let envelope: EncryptedVaultFile = serde_json::from_str(&raw)?;
        if envelope.version != VAULT_VERSION {
            return Err(VaultError::UnsupportedVersion(envelope.version));
        }
        if envelope.kdf != VAULT_KDF_ID || envelope.cipher != VAULT_CIPHER_ID {
            return Err(VaultError::InvalidHeader(format!(
                "kdf={} cipher={}",
                envelope.kdf, envelope.cipher
            )));
        }

        let salt_vec = B64
            .decode(envelope.salt_b64.as_bytes())
            .map_err(|_| VaultError::InvalidEncoding)?;
        let nonce_vec = B64
            .decode(envelope.nonce_b64.as_bytes())
            .map_err(|_| VaultError::InvalidEncoding)?;
        let ciphertext = B64
            .decode(envelope.ciphertext_b64.as_bytes())
            .map_err(|_| VaultError::InvalidEncoding)?;

        if salt_vec.len() != 16 || nonce_vec.len() != 12 {
            return Err(VaultError::InvalidEncoding);
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&salt_vec);

        let key = Self::derive_key(passphrase, &salt)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*key));
        let aad = Self::header_aad(envelope.version, &envelope.kdf, &envelope.cipher);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_vec),
                    Payload {
                        msg: ciphertext.as_slice(),
                        aad: &aad,
                    },
                )
                .map_err(|_| VaultError::AuthFailed)?,
        );

        let secrets: VaultSecrets = serde_json::from_slice(plaintext.as_ref())?;
        Ok(secrets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_aead_roundtrip_and_tamper_detection() {
        let path = std::env::temp_dir().join(format!(
            "sysaudit_vault_test_{}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);

        let mut secrets = VaultSecrets {
            provider: "gemini".to_string(),
            model: "gemini-2.5-flash".to_string(),
            api_keys: BTreeMap::new(),
            custom_endpoint: None,
        };
        secrets
            .api_keys
            .insert("gemini".to_string(), "sk-test-secret-12345".to_string());

        assert!(AeadVault::save(&path, "mot-de-passe-maitre-fort", &secrets).is_ok());

        // Déchiffrement valide
        let loaded = AeadVault::load(&path, "mot-de-passe-maitre-fort");
        assert!(loaded.is_ok());
        if let Ok(s) = loaded {
            assert_eq!(s.provider, "gemini");
            assert_eq!(
                s.api_keys.get("gemini").map(|v| v.as_str()),
                Some("sk-test-secret-12345")
            );
        }

        // Mauvais mot de passe -> échec AEAD garanti
        let wrong = AeadVault::load(&path, "mauvais-mdp");
        assert!(matches!(wrong, Err(VaultError::AuthFailed)));

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn vault_rejects_empty_path_and_header_tampering() {
        let mut secrets = VaultSecrets {
            provider: "gemini".to_string(),
            model: "gemini-2.5-flash".to_string(),
            api_keys: BTreeMap::new(),
            custom_endpoint: Some("https://example.invalid".to_string()),
        };
        secrets.api_keys.insert("gemini".to_string(), "sk-123".to_string());

        assert!(matches!(
            AeadVault::save(Path::new(""), "passphrase-strong", &secrets),
            Err(VaultError::NoPrivateDir)
        ));

        let path = std::env::temp_dir().join(format!("sysaudit_vault_hdr_{}.json", std::process::id()));
        let _ = fs::remove_file(&path);
        assert!(AeadVault::save(&path, "passphrase-strong", &secrets).is_ok());

        let raw = fs::read_to_string(&path).unwrap_or_default();
        let tampered_ver = raw.replace("\"version\": 2", "\"version\": 1");
        let _ = fs::write(&path, tampered_ver);
        assert!(matches!(
            AeadVault::load(&path, "passphrase-strong"),
            Err(VaultError::UnsupportedVersion(1))
        ));

        let tampered_kdf = raw.replace(VAULT_KDF_ID, "pbkdf2");
        let _ = fs::write(&path, tampered_kdf);
        assert!(matches!(
            AeadVault::load(&path, "passphrase-strong"),
            Err(VaultError::InvalidHeader(_))
        ));

        secrets.zeroize();
        assert!(secrets.provider.is_empty());
        assert!(secrets.api_keys.is_empty());
        assert!(secrets.custom_endpoint.is_none());

        let _ = fs::remove_file(&path);
    }
}
