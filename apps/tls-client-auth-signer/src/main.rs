use {
    anyhow::{Context, anyhow, bail},
    clap::Parser,
    serde::Deserialize,
    solana_keypair::{Keypair, read_keypair_file},
    solana_pubkey::Pubkey,
    solana_signer::Signer,
    std::{net::SocketAddr, path::PathBuf, sync::Arc},
    tonic::{
        Request, Response, Status,
        metadata::{AsciiMetadataValue, MetadataMap},
        transport::{Identity, Server, ServerTlsConfig},
    },
    tracing::info,
    yellowstone_jet_tls_client_auth_signer_proto::tls_client_auth_signer::{
        GetIdentityRequest, GetIdentityResponse, SignTlsClientAuthRequest,
        SignTlsClientAuthResponse,
        tls_client_auth_signer_server::{TlsClientAuthSigner, TlsClientAuthSignerServer},
    },
    yellowstone_jet_tpu_client::identity::{
        ED25519_SIGNATURE_SCHEME, TLS13_CLIENT_CERTIFICATE_VERIFY_CONTEXT,
    },
};

#[derive(Debug, Parser)]
#[command(author, version, about)]
struct Args {
    #[arg(long)]
    config: PathBuf,

    #[arg(long, default_value_t = false)]
    check: bool,
}

#[derive(Debug)]
struct ConfigTlsClientAuthSigner {
    bind: SocketAddr,
    keypair: PathBuf,
    x_token: Option<String>,
    allow_insecure_http: bool,
    tls_cert_pem: Option<PathBuf>,
    tls_key_pem: Option<PathBuf>,
    json_logs: bool,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ConfigTlsClientAuthSignerFile {
    Flat(ConfigTlsClientAuthSignerFlat),
    Legacy(ConfigTlsClientAuthSignerLegacy),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigTlsClientAuthSignerFlat {
    #[serde(default = "default_bind")]
    bind: SocketAddr,
    keypair: PathBuf,
    x_token: Option<String>,
    #[serde(default)]
    allow_insecure_http: bool,
    tls_cert_pem: Option<PathBuf>,
    tls_key_pem: Option<PathBuf>,
    #[serde(default)]
    json_logs: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigTlsClientAuthSignerLegacy {
    #[serde(default)]
    tracing: ConfigTracingLegacy,
    listen: ConfigListenLegacy,
    identity: ConfigIdentityLegacy,
    #[serde(default)]
    auth: ConfigAuthLegacy,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigTracingLegacy {
    #[serde(default)]
    json: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigIdentityLegacy {
    keypair: PathBuf,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigAuthLegacy {
    x_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigListenLegacy {
    bind: SocketAddr,
    #[serde(default)]
    allow_insecure_http: bool,
    tls: Option<ConfigListenTlsLegacy>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigListenTlsLegacy {
    cert_pem: PathBuf,
    key_pem: PathBuf,
}

fn default_bind() -> SocketAddr {
    "127.0.0.1:9000".parse().expect("valid default bind")
}

impl From<ConfigTlsClientAuthSignerFlat> for ConfigTlsClientAuthSigner {
    fn from(config: ConfigTlsClientAuthSignerFlat) -> Self {
        Self {
            bind: config.bind,
            keypair: config.keypair,
            x_token: config.x_token,
            allow_insecure_http: config.allow_insecure_http,
            tls_cert_pem: config.tls_cert_pem,
            tls_key_pem: config.tls_key_pem,
            json_logs: config.json_logs,
        }
    }
}

impl From<ConfigTlsClientAuthSignerLegacy> for ConfigTlsClientAuthSigner {
    fn from(config: ConfigTlsClientAuthSignerLegacy) -> Self {
        let (tls_cert_pem, tls_key_pem) = match config.listen.tls {
            Some(tls) => (Some(tls.cert_pem), Some(tls.key_pem)),
            None => (None, None),
        };
        Self {
            bind: config.listen.bind,
            keypair: config.identity.keypair,
            x_token: config.auth.x_token,
            allow_insecure_http: config.listen.allow_insecure_http,
            tls_cert_pem,
            tls_key_pem,
            json_logs: config.tracing.json,
        }
    }
}

#[derive(Clone)]
struct TlsClientAuthSignerService {
    keypair: Arc<Keypair>,
    expected_x_token: Option<AsciiMetadataValue>,
}

impl TlsClientAuthSignerService {
    fn new(keypair: Keypair, expected_x_token: Option<String>) -> anyhow::Result<Self> {
        let expected_x_token = expected_x_token
            .as_deref()
            .map(AsciiMetadataValue::try_from)
            .transpose()
            .map_err(|error| anyhow!("invalid x-token: {error}"))?;
        Ok(Self {
            keypair: Arc::new(keypair),
            expected_x_token,
        })
    }

    fn check_auth(&self, metadata: &MetadataMap) -> Result<(), Status> {
        let Some(expected) = &self.expected_x_token else {
            return Ok(());
        };
        let provided = metadata
            .get("x-token")
            .ok_or_else(|| Status::unauthenticated("missing x-token"))?;
        if provided != expected {
            return Err(Status::unauthenticated("invalid x-token"));
        }
        Ok(())
    }
}

#[tonic::async_trait]
impl TlsClientAuthSigner for TlsClientAuthSignerService {
    async fn get_identity(
        &self,
        request: Request<GetIdentityRequest>,
    ) -> Result<Response<GetIdentityResponse>, Status> {
        self.check_auth(request.metadata())?;
        Ok(Response::new(GetIdentityResponse {
            pubkey: self.keypair.pubkey().to_bytes().to_vec(),
        }))
    }

    async fn sign_tls_client_auth(
        &self,
        request: Request<SignTlsClientAuthRequest>,
    ) -> Result<Response<SignTlsClientAuthResponse>, Status> {
        self.check_auth(request.metadata())?;
        let request = request.into_inner();
        validate_sign_request(self.keypair.pubkey(), &request)?;

        let signature = self.keypair.sign_message(&request.message);
        Ok(Response::new(SignTlsClientAuthResponse {
            signature: signature.as_ref().to_vec(),
        }))
    }
}

fn validate_sign_request(
    expected_pubkey: Pubkey,
    request: &SignTlsClientAuthRequest,
) -> Result<(), Status> {
    if request.signature_scheme != ED25519_SIGNATURE_SCHEME {
        return Err(Status::invalid_argument("unsupported signature scheme"));
    }

    let requested_pubkey = Pubkey::try_from(request.pubkey.as_slice())
        .map_err(|_| Status::invalid_argument("invalid pubkey"))?;
    if requested_pubkey != expected_pubkey {
        return Err(Status::permission_denied("pubkey mismatch"));
    }

    validate_tls_client_auth_message(&request.message)
}

// This deliberately accepts only the exact TLS 1.3 client CertificateVerify
// payload shape:
// - 64 bytes of 0x20 padding
// - the fixed "TLS 1.3, client CertificateVerify\0" context string
// - a 32-byte or 48-byte handshake transcript hash
//
// For the current Solana wire formats, this cannot overlap a valid Solana
// transaction message signing payload:
// - a legacy Solana message beginning with 0x20 would imply a 32-signer header
//   and at least 32 account keys, which is already invalid and far larger than
//   130/146 bytes
// - a versioned Solana message must start with the version prefix bit set,
//   so v0 starts with 0x80 and the current draft v1 starts with 0x81, not 0x20
// - the Solana signing payload is the raw message bytes; interpreted as a raw
//   current-draft v1 message body, the first byte here would decode as
//   num_required_signatures=32, which is invalid for the current v1 format
//
// We can validate the fixed TLS context bytes and constrain the transcript hash
// to the expected SHA-256/SHA-384 lengths, but we cannot validate the contents
// of that hash without having the full TLS transcript locally.
fn validate_tls_client_auth_message(message: &[u8]) -> Result<(), Status> {
    let (padding, rest) = message.split_at(64);
    if padding.iter().any(|byte| *byte != 0x20) {
        return Err(Status::invalid_argument("invalid tls client auth padding"));
    }

    let Some((context, handshake_hash)) =
        rest.split_at_checked(TLS13_CLIENT_CERTIFICATE_VERIFY_CONTEXT.len())
    else {
        return Err(Status::invalid_argument(
            "invalid tls client auth message length",
        ));
    };
    if context != TLS13_CLIENT_CERTIFICATE_VERIFY_CONTEXT {
        return Err(Status::invalid_argument("invalid tls client auth context"));
    }
    if !matches!(handshake_hash.len(), 32 | 48) {
        return Err(Status::invalid_argument(
            "invalid tls client auth transcript hash length",
        ));
    }

    Ok(())
}

fn load_config(path: &PathBuf) -> anyhow::Result<ConfigTlsClientAuthSigner> {
    let bytes = std::fs::read(path).with_context(|| format!("failed to read config {path:?}"))?;
    let config = serde_yaml::from_slice::<ConfigTlsClientAuthSignerFile>(&bytes)
        .context("failed to deserialize config")?;
    Ok(match config {
        ConfigTlsClientAuthSignerFile::Flat(config) => config.into(),
        ConfigTlsClientAuthSignerFile::Legacy(config) => config.into(),
    })
}

fn setup_tracing(json: bool) {
    let env_filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    let fmt = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_ansi(!json);
    if json {
        fmt.json().init();
    } else {
        fmt.init();
    }
}

fn validate_config(config: &ConfigTlsClientAuthSigner) -> anyhow::Result<()> {
    match (&config.tls_cert_pem, &config.tls_key_pem) {
        (Some(_), Some(_)) | (None, None) => {}
        _ => bail!("tls_cert_pem and tls_key_pem must be set together"),
    }

    if config.tls_cert_pem.is_none() && !config.allow_insecure_http {
        bail!("tls is required unless listen.allow_insecure_http is true");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let config = load_config(&args.config)?;
    validate_config(&config)?;
    if args.check {
        return Ok(());
    }

    setup_tracing(config.json_logs);

    let keypair = read_keypair_file(&config.keypair)
        .map_err(|error| anyhow!(error.to_string()))
        .with_context(|| {
            format!(
                "failed to read signer keypair from {}",
                config.keypair.display()
            )
        })?;
    let identity = keypair.pubkey();
    let service = TlsClientAuthSignerService::new(keypair, config.x_token)?;

    let mut server = Server::builder();
    if let (Some(cert_pem), Some(key_pem)) = (&config.tls_cert_pem, &config.tls_key_pem) {
        let cert = std::fs::read(cert_pem)
            .with_context(|| format!("failed to read tls cert {}", cert_pem.display()))?;
        let key = std::fs::read(key_pem)
            .with_context(|| format!("failed to read tls key {}", key_pem.display()))?;
        server =
            server.tls_config(ServerTlsConfig::new().identity(Identity::from_pem(cert, key)))?;
    } else {
        info!("starting in insecure http mode");
    }

    info!(
        bind = %config.bind,
        identity = %identity,
        tls = config.tls_cert_pem.is_some(),
        "starting tls client auth signer",
    );

    server
        .add_service(TlsClientAuthSignerServer::new(service))
        .serve(config.bind)
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use {super::*, solana_signature::Signature};

    fn valid_message(hash_len: usize) -> Vec<u8> {
        let mut message = vec![0x20; 64];
        message.extend_from_slice(TLS13_CLIENT_CERTIFICATE_VERIFY_CONTEXT);
        message.extend(std::iter::repeat_n(0x42, hash_len));
        message
    }

    #[test]
    fn accepts_valid_tls_client_auth_messages() {
        assert!(validate_tls_client_auth_message(&valid_message(32)).is_ok());
        assert!(validate_tls_client_auth_message(&valid_message(48)).is_ok());
    }

    #[test]
    fn rejects_invalid_tls_client_auth_messages() {
        assert!(validate_tls_client_auth_message(&valid_message(16)).is_err());

        let mut invalid_context = valid_message(32);
        invalid_context[64] = b'X';
        assert!(validate_tls_client_auth_message(&invalid_context).is_err());

        let mut invalid_padding = valid_message(32);
        invalid_padding[0] = 0;
        assert!(validate_tls_client_auth_message(&invalid_padding).is_err());
    }

    #[test]
    fn rejects_wrong_pubkey_and_scheme() {
        let keypair = Keypair::new();
        let request = SignTlsClientAuthRequest {
            pubkey: Pubkey::new_unique().to_bytes().to_vec(),
            signature_scheme: ED25519_SIGNATURE_SCHEME,
            message: valid_message(32),
        };
        assert!(validate_sign_request(keypair.pubkey(), &request).is_err());

        let request = SignTlsClientAuthRequest {
            pubkey: keypair.pubkey().to_bytes().to_vec(),
            signature_scheme: 1,
            message: valid_message(32),
        };
        assert!(validate_sign_request(keypair.pubkey(), &request).is_err());
    }

    #[test]
    fn signs_valid_tls_client_auth_request() {
        let keypair = Keypair::new();
        let request = SignTlsClientAuthRequest {
            pubkey: keypair.pubkey().to_bytes().to_vec(),
            signature_scheme: ED25519_SIGNATURE_SCHEME,
            message: valid_message(32),
        };
        validate_sign_request(keypair.pubkey(), &request).unwrap();
        let signature = keypair.sign_message(&request.message);
        let signature = Signature::try_from(signature.as_ref()).unwrap();
        assert!(signature.verify(&keypair.pubkey().to_bytes(), &request.message));
    }

    #[test]
    fn parses_flat_config() {
        let yaml = r#"
bind: 127.0.0.1:9000
allow_insecure_http: true
keypair: /tmp/stub-identity.json
x_token: replace-me
"#;
        let config =
            serde_yaml::from_str::<ConfigTlsClientAuthSignerFile>(yaml).expect("parse config");
        let config = match config {
            ConfigTlsClientAuthSignerFile::Flat(config) => ConfigTlsClientAuthSigner::from(config),
            ConfigTlsClientAuthSignerFile::Legacy(config) => {
                ConfigTlsClientAuthSigner::from(config)
            }
        };
        assert_eq!(config.bind, "127.0.0.1:9000".parse().expect("socket addr"));
        assert_eq!(config.keypair, PathBuf::from("/tmp/stub-identity.json"));
        assert_eq!(config.x_token.as_deref(), Some("replace-me"));
        assert!(config.allow_insecure_http);
        assert!(config.tls_cert_pem.is_none());
        assert!(!config.json_logs);
    }

    #[test]
    fn parses_legacy_config() {
        let yaml = r#"
tracing:
  json: true
listen:
  bind: 127.0.0.1:9000
  allow_insecure_http: true
identity:
  keypair: /tmp/stub-identity.json
auth:
  x_token: replace-me
"#;
        let config =
            serde_yaml::from_str::<ConfigTlsClientAuthSignerFile>(yaml).expect("parse config");
        let config = match config {
            ConfigTlsClientAuthSignerFile::Flat(config) => ConfigTlsClientAuthSigner::from(config),
            ConfigTlsClientAuthSignerFile::Legacy(config) => {
                ConfigTlsClientAuthSigner::from(config)
            }
        };
        assert_eq!(config.bind, "127.0.0.1:9000".parse().expect("socket addr"));
        assert_eq!(config.keypair, PathBuf::from("/tmp/stub-identity.json"));
        assert_eq!(config.x_token.as_deref(), Some("replace-me"));
        assert!(config.allow_insecure_http);
        assert!(config.json_logs);
    }
}
