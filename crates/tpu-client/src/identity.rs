use {
    rustls::crypto::ring,
    rustls::{
        Error as RustlsError, SignatureAlgorithm, SignatureScheme,
        client::ResolvesClientCert,
        pki_types::{CertificateDer, SubjectPublicKeyInfoDer, alg_id},
        sign::{CertifiedKey, Signer as RustlsSigner, SigningKey, public_key_to_spki},
    },
    serde::Deserialize,
    solana_keypair::Keypair,
    solana_pubkey::Pubkey,
    solana_signer::Signer as SolanaSigner,
    solana_tls_utils::new_dummy_x509_certificate,
    std::{fmt, sync::Arc, time::Duration},
    tokio::runtime::Handle,
    tonic::{
        Request,
        metadata::AsciiMetadataValue,
        transport::{Channel, ClientTlsConfig, Endpoint},
    },
    tracing::warn,
    yellowstone_jet_tls_client_auth_signer_proto::tls_client_auth_signer::{
        GetIdentityRequest, SignTlsClientAuthRequest,
        tls_client_auth_signer_client::TlsClientAuthSignerClient,
    },
};

pub const TLS13_CLIENT_CERTIFICATE_VERIFY_CONTEXT: &[u8; 34] =
    b"TLS 1.3, client CertificateVerify\x00";
pub const ED25519_SIGNATURE_SCHEME: u32 = 0x0807;

#[derive(Debug)]
pub enum QuicClientIdentity {
    LocalKeypair(Keypair),
    RemoteTlsSigner(RemoteTlsSignerConfig),
}

impl QuicClientIdentity {
    pub fn pubkey(&self) -> Pubkey {
        match self {
            Self::LocalKeypair(keypair) => keypair.pubkey(),
            Self::RemoteTlsSigner(config) => config.pubkey,
        }
    }

    pub(crate) fn into_resolved(
        self,
        runtime: Handle,
    ) -> Result<ResolvedQuicClientIdentity, String> {
        match self {
            Self::LocalKeypair(keypair) => {
                let pubkey = keypair.pubkey();
                let (certificate, private_key) = new_dummy_x509_certificate(&keypair);
                let certified_key = CertifiedKey::from_der(
                    vec![certificate],
                    private_key,
                    &ring::default_provider(),
                )
                .map_err(|error| format!("failed to create local client certificate: {error}"))?;

                Ok(ResolvedQuicClientIdentity {
                    pubkey,
                    cert_resolver: Arc::new(FixedClientCertResolver::new(certified_key)),
                    updates_enabled: true,
                })
            }
            Self::RemoteTlsSigner(config) => {
                let pubkey = config.pubkey;
                let certificate = dummy_x509_certificate_from_pubkey(pubkey);
                let signing_key = Arc::new(RemoteTlsSigningKey::new(config, runtime)?);
                let certified_key = CertifiedKey::new(vec![certificate], signing_key);
                Ok(ResolvedQuicClientIdentity {
                    pubkey,
                    cert_resolver: Arc::new(FixedClientCertResolver::new(certified_key)),
                    updates_enabled: false,
                })
            }
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RemoteTlsSignerConfig {
    pub endpoint: String,
    #[serde(deserialize_with = "deserialize_pubkey")]
    pub pubkey: Pubkey,
    pub x_token: Option<String>,
    #[serde(
        default = "RemoteTlsSignerConfig::default_connect_timeout",
        with = "humantime_serde"
    )]
    pub connect_timeout: Duration,
    #[serde(
        default = "RemoteTlsSignerConfig::default_sign_timeout",
        with = "humantime_serde"
    )]
    pub sign_timeout: Duration,
}

impl RemoteTlsSignerConfig {
    pub const fn default_connect_timeout() -> Duration {
        Duration::from_secs(3)
    }

    pub const fn default_sign_timeout() -> Duration {
        Duration::from_secs(1)
    }

    pub async fn fetch_identity(&self) -> Result<Pubkey, String> {
        Self::fetch_identity_with_options(
            self.endpoint.clone(),
            self.x_token.clone(),
            self.connect_timeout,
            self.sign_timeout,
        )
        .await
    }

    pub async fn fetch_identity_with_options(
        endpoint: String,
        x_token: Option<String>,
        connect_timeout: Duration,
        sign_timeout: Duration,
    ) -> Result<Pubkey, String> {
        RemoteTlsSigningKey::fetch_identity(endpoint, x_token, connect_timeout, sign_timeout).await
    }
}

fn deserialize_pubkey<'de, D>(deserializer: D) -> Result<Pubkey, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer)?
        .parse()
        .map_err(serde::de::Error::custom)
}

pub(crate) struct ResolvedQuicClientIdentity {
    pub(crate) pubkey: Pubkey,
    pub(crate) cert_resolver: Arc<dyn ResolvesClientCert>,
    pub(crate) updates_enabled: bool,
}

#[derive(Debug)]
struct FixedClientCertResolver {
    certified_key: Arc<CertifiedKey>,
}

impl FixedClientCertResolver {
    fn new(certified_key: CertifiedKey) -> Self {
        Self {
            certified_key: Arc::new(certified_key),
        }
    }
}

impl ResolvesClientCert for FixedClientCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.certified_key))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[derive(Clone)]
struct RemoteTlsSigningKey {
    pubkey: Pubkey,
    channel: Channel,
    x_token: Option<AsciiMetadataValue>,
    sign_timeout: Duration,
    runtime: Handle,
}

impl fmt::Debug for RemoteTlsSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteTlsSigningKey")
            .field("pubkey", &self.pubkey)
            .field("sign_timeout", &self.sign_timeout)
            .finish()
    }
}

impl RemoteTlsSigningKey {
    fn new(config: RemoteTlsSignerConfig, runtime: Handle) -> Result<Self, String> {
        let mut endpoint = Endpoint::from_shared(config.endpoint.clone())
            .map_err(|error| {
                format!(
                    "invalid remote tls signer endpoint {}: {error}",
                    config.endpoint
                )
            })?
            .connect_timeout(config.connect_timeout)
            .timeout(config.sign_timeout);

        if config.endpoint.starts_with("https://") {
            endpoint = endpoint
                .tls_config(ClientTlsConfig::new().with_native_roots())
                .map_err(|error| format!("invalid remote tls signer tls config: {error}"))?;
        }

        let x_token = config
            .x_token
            .as_deref()
            .map(AsciiMetadataValue::try_from)
            .transpose()
            .map_err(|error| format!("invalid remote tls signer x-token: {error}"))?;

        Ok(Self {
            pubkey: config.pubkey,
            channel: endpoint.connect_lazy(),
            x_token,
            sign_timeout: config.sign_timeout,
            runtime,
        })
    }

    async fn request_signature(&self, message: Vec<u8>) -> Result<Vec<u8>, RustlsError> {
        let mut client = TlsClientAuthSignerClient::new(self.channel.clone());
        let mut request = Request::new(SignTlsClientAuthRequest {
            pubkey: self.pubkey.to_bytes().to_vec(),
            signature_scheme: ED25519_SIGNATURE_SCHEME,
            message,
        });
        if let Some(x_token) = &self.x_token {
            request.metadata_mut().insert("x-token", x_token.clone());
        }
        let response =
            tokio::time::timeout(self.sign_timeout, client.sign_tls_client_auth(request))
                .await
                .map_err(|_| RustlsError::General("remote tls signer timed out".to_owned()))?
                .map_err(|status| {
                    RustlsError::General(format!("remote tls signer request failed: {status}"))
                })?;
        Ok(response.into_inner().signature)
    }

    fn sign_sync(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        let message = message.to_vec();
        if Handle::try_current().is_ok() {
            tokio::task::block_in_place(|| self.runtime.block_on(self.request_signature(message)))
        } else {
            self.runtime.block_on(self.request_signature(message))
        }
    }

    pub async fn fetch_identity(
        endpoint: String,
        x_token: Option<String>,
        connect_timeout: Duration,
        sign_timeout: Duration,
    ) -> Result<Pubkey, String> {
        let mut endpoint = Endpoint::from_shared(endpoint.clone())
            .map_err(|error| format!("invalid remote tls signer endpoint {}: {error}", endpoint))?
            .connect_timeout(connect_timeout)
            .timeout(sign_timeout);

        if endpoint.uri().scheme_str() == Some("https") {
            endpoint = endpoint
                .tls_config(ClientTlsConfig::new().with_native_roots())
                .map_err(|error| format!("invalid remote tls signer tls config: {error}"))?;
        }

        let channel = endpoint
            .connect()
            .await
            .map_err(|error| format!("failed to connect to remote tls signer: {error}"))?;
        let mut client = TlsClientAuthSignerClient::new(channel);
        let mut request = Request::new(GetIdentityRequest {});
        if let Some(x_token) = x_token.as_deref() {
            let x_token = AsciiMetadataValue::try_from(x_token)
                .map_err(|error| format!("invalid remote tls signer x-token: {error}"))?;
            request.metadata_mut().insert("x-token", x_token);
        }
        let response = client
            .get_identity(request)
            .await
            .map_err(|status| format!("failed to fetch remote tls signer identity: {status}"))?;

        Pubkey::try_from(response.into_inner().pubkey.as_slice())
            .map_err(|error| format!("invalid pubkey returned by remote tls signer: {error}"))
    }
}

impl SigningKey for RemoteTlsSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn RustlsSigner>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(RemoteTlsSigner(self.clone())) as Box<dyn RustlsSigner>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(public_key_to_spki(&alg_id::ED25519, self.pubkey.to_bytes()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

#[derive(Clone)]
struct RemoteTlsSigner(RemoteTlsSigningKey);

impl fmt::Debug for RemoteTlsSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteTlsSigner")
            .field("pubkey", &self.0.pubkey)
            .finish()
    }
}

impl RustlsSigner for RemoteTlsSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        self.0.sign_sync(message)
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

pub(crate) fn dummy_x509_certificate_from_pubkey(pubkey: Pubkey) -> CertificateDer<'static> {
    let mut cert_der = Vec::<u8>::with_capacity(0xf4);
    cert_der.extend_from_slice(&[
        0x30, 0x81, 0xf6, 0x30, 0x81, 0xa9, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x08, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x30, 0x16,
        0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0b, 0x53, 0x6f, 0x6c, 0x61,
        0x6e, 0x61, 0x20, 0x6e, 0x6f, 0x64, 0x65, 0x30, 0x20, 0x17, 0x0d, 0x37, 0x30, 0x30, 0x31,
        0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x18, 0x0f, 0x34, 0x30, 0x39, 0x36,
        0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x00, 0x30, 0x2a,
        0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ]);
    cert_der.extend_from_slice(&pubkey.to_bytes());
    cert_der.extend_from_slice(&[
        0xa3, 0x29, 0x30, 0x27, 0x30, 0x17, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x01, 0x01, 0xff, 0x04,
        0x0d, 0x30, 0x0b, 0x82, 0x09, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x30,
        0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x05,
        0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ]);
    CertificateDer::from(cert_der)
}

pub fn warn_if_identity_updates_disabled(updates_enabled: bool) -> bool {
    if !updates_enabled {
        warn!("identity updates are disabled for remote tls signer mode");
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use {super::*, rustls::sign::SigningKey};

    #[test]
    fn test_dummy_x509_certificate_matches_local_generator() {
        let keypair = Keypair::new();
        let remote = dummy_x509_certificate_from_pubkey(keypair.pubkey());
        let (local, _) = new_dummy_x509_certificate(&keypair);
        assert_eq!(remote.as_ref(), local.as_ref());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_remote_signing_key_only_offers_ed25519() {
        let config = RemoteTlsSignerConfig {
            endpoint: "http://127.0.0.1:1".to_owned(),
            pubkey: Pubkey::new_unique(),
            x_token: None,
            connect_timeout: Duration::from_secs(1),
            sign_timeout: Duration::from_secs(1),
        };
        let signing_key = RemoteTlsSigningKey::new(config, Handle::current()).unwrap();
        assert!(
            signing_key
                .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                .is_none()
        );
        assert!(
            signing_key
                .choose_scheme(&[SignatureScheme::ED25519])
                .is_some()
        );
        assert_eq!(signing_key.algorithm(), SignatureAlgorithm::ED25519);
    }
}
