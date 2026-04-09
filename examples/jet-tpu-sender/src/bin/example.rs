use {
    clap::{Parser, ValueEnum},
    solana_client::nonblocking::rpc_client::RpcClient,
    solana_commitment_config::CommitmentConfig,
    solana_hash::Hash,
    solana_keypair::{Keypair, Signature},
    solana_message::{v0, VersionedMessage},
    solana_pubkey::Pubkey,
    solana_signer::Signer,
    solana_system_interface::instruction::transfer,
    solana_transaction::versioned::VersionedTransaction,
    std::{env, path::PathBuf, sync::Arc, vec},
    yellowstone_jet_tpu_client::{
        core::TpuSenderResponse,
        identity::{QuicClientIdentity, RemoteTlsSignerConfig},
        smart_tpu::sender::{
            create_yellowstone_tpu_sender_with_callback_and_identity, Endpoints,
            NewYellowstoneTpuSender, SlotTrackingSource, YellowstoneTpuSender,
            YellowstoneTpuSenderConfig,
        },
    },
};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum SlotTrackingSourceArg {
    #[cfg(feature = "yellowstone-grpc")]
    YellowstoneGrpc,
    #[cfg(feature = "slot-tracking-ws")]
    Websocket,
}

impl Default for SlotTrackingSourceArg {
    fn default() -> Self {
        cfg_if::cfg_if! {
            if #[cfg(feature = "yellowstone-grpc")] {
                Self::YellowstoneGrpc
            } else if #[cfg(feature = "slot-tracking-ws")] {
                Self::Websocket
            } else {
                compile_error!("example requires either `yellowstone-grpc` or `slot-tracking-ws`");
            }
        }
    }
}

impl From<SlotTrackingSourceArg> for SlotTrackingSource {
    fn from(value: SlotTrackingSourceArg) -> Self {
        match value {
            #[cfg(feature = "yellowstone-grpc")]
            SlotTrackingSourceArg::YellowstoneGrpc => SlotTrackingSource::YellowstoneGrpc,
            #[cfg(feature = "slot-tracking-ws")]
            SlotTrackingSourceArg::Websocket => SlotTrackingSource::Websocket,
        }
    }
}

#[derive(clap::Parser, Debug)]
struct Args {
    #[clap(long, short)]
    /// Path to .env file to load
    dotenv: Option<PathBuf>,
    /// Endpoint to Yellowstone gRPC service
    #[clap(long, short)]
    rpc: Option<String>,
    #[clap(long, short)]
    grpc: Option<String>,
    /// Slot tracking backend used for leader prediction.
    #[clap(long, value_enum, default_value_t = SlotTrackingSourceArg::default())]
    slot_tracking_source: SlotTrackingSourceArg,
    /// Optional websocket endpoint for `slotSubscribe`.
    #[clap(long)]
    ws: Option<String>,
    /// X-Token for Yellowstone gRPC service
    x_token: Option<String>,
    ///
    /// Path to identity keypair file
    ///
    identity: Option<PathBuf>,
    ///
    /// Recipient pubkey
    ///
    #[clap(long)]
    recipient: Option<String>,
    /// Remote QUIC signer endpoint. If set, TPU QUIC client-auth is delegated to
    /// the remote signer while transaction signing continues to use `identity`.
    /// If `remote_signer_pubkey` is omitted, the pubkey is discovered from the
    /// signer at startup.
    #[clap(long)]
    remote_signer_endpoint: Option<String>,
    /// Expected pubkey of the remote QUIC signer. Optional in discovery mode.
    #[clap(long)]
    remote_signer_pubkey: Option<String>,
    /// Optional X-Token for the remote QUIC signer.
    #[clap(long)]
    remote_signer_x_token: Option<String>,
}

async fn send_lamports(
    tpu_sender: &mut YellowstoneTpuSender,
    identity: &Keypair,
    recipient: &Pubkey,
    lamports: u64,
    latest_blockhash: Hash,
) -> Signature {
    let instructions = vec![transfer(&identity.pubkey(), &recipient, lamports)];

    let transaction = VersionedTransaction::try_new(
        VersionedMessage::V0(
            v0::Message::try_compile(&identity.pubkey(), &instructions, &[], latest_blockhash)
                .expect("try_compile"),
        ),
        &[&identity],
    )
    .expect("try_new");
    let signature = transaction.signatures[0];
    let bincoded_txn = bincode::serialize(&transaction).expect("bincode::serialize");

    // Send the transaction to the current leader
    tpu_sender
        .send_txn(signature, bincoded_txn)
        .await
        .expect("send_transaction");

    signature
}

#[tokio::main]
async fn main() {
    use std::io::Write;

    let mut out = std::io::stdout();

    let args = Args::parse();
    if let Ok(env_path) = args.dotenv.unwrap_or("./.env".into()).canonicalize() {
        if dotenvy::from_path(env_path).is_err() {
            eprintln!("Warning: Failed to load .env file");
        }
    } else {
        eprintln!("Warning: Failed to canonicalize .env file path");
    }

    let recipient_pubkey: Pubkey = match args.recipient {
        Some(recipient) => recipient.parse().expect("Failed to parse recipient pubkey"),
        None => Pubkey::new_unique(),
    };

    let rpc_endpoint = match args.rpc {
        Some(endpoint) => endpoint,
        None => env::var("RPC_ENDPOINT")
            .expect("RPC_ENDPOINT must be set in dotenv file or environment"),
    };

    let grpc_endpoint = match args.slot_tracking_source {
        #[cfg(feature = "yellowstone-grpc")]
        SlotTrackingSourceArg::YellowstoneGrpc => Some(match args.grpc {
            Some(endpoint) => endpoint,
            None => env::var("GRPC_ENDPOINT")
                .expect("GRPC_ENDPOINT must be set in dotenv file or environment"),
        }),
        #[cfg(feature = "slot-tracking-ws")]
        SlotTrackingSourceArg::Websocket => None,
    };

    let grpc_x_token = match args.x_token {
        Some(x_token) => Some(x_token),
        None => match env::var("GRPC_X_TOKEN") {
            Ok(token) => Some(token),
            Err(_) => {
                eprintln!("Warning: GRPC_X_TOKEN not set in dotenv file or environment");
                None
            }
        },
    };
    let ws_endpoint = args.ws.or_else(|| env::var("WS_ENDPOINT").ok());

    let tx_signer = match args.identity {
        Some(path) => {
            solana_keypair::read_keypair_file(path).expect("Failed to read identity keypair file")
        }
        None => {
            if let Ok(identity_path) = env::var("IDENTITY") {
                solana_keypair::read_keypair_file(identity_path)
                    .expect("Failed to read identity keypair file from ENV")
            } else {
                eprintln!(
                    "IDENTITY not set in dotenv file or environment, using new random identity"
                );
                Keypair::new()
            }
        }
    };

    let remote_signer_endpoint = args
        .remote_signer_endpoint
        .or_else(|| env::var("REMOTE_SIGNER_ENDPOINT").ok());
    let remote_signer_pubkey = args
        .remote_signer_pubkey
        .or_else(|| env::var("REMOTE_SIGNER_PUBKEY").ok());
    let remote_signer_x_token = args
        .remote_signer_x_token
        .or_else(|| env::var("REMOTE_SIGNER_X_TOKEN").ok());

    let quic_identity = match remote_signer_endpoint {
        Some(endpoint) => {
            let pubkey = match remote_signer_pubkey {
                Some(pubkey) => {
                    let expected_pubkey = pubkey
                        .parse()
                        .expect("Failed to parse remote signer pubkey");
                    let fetched_pubkey = RemoteTlsSignerConfig::fetch_identity_with_options(
                        endpoint.clone(),
                        remote_signer_x_token.clone(),
                        RemoteTlsSignerConfig::default_connect_timeout(),
                        RemoteTlsSignerConfig::default_sign_timeout(),
                    )
                    .await
                    .expect("Failed to fetch remote signer identity");
                    assert_eq!(
                        fetched_pubkey, expected_pubkey,
                        "remote signer returned unexpected pubkey"
                    );
                    expected_pubkey
                }
                None => RemoteTlsSignerConfig::fetch_identity_with_options(
                    endpoint.clone(),
                    remote_signer_x_token.clone(),
                    RemoteTlsSignerConfig::default_connect_timeout(),
                    RemoteTlsSignerConfig::default_sign_timeout(),
                )
                .await
                .expect("Failed to discover remote signer identity"),
            };

            let config = RemoteTlsSignerConfig {
                endpoint,
                pubkey,
                x_token: remote_signer_x_token,
                connect_timeout: RemoteTlsSignerConfig::default_connect_timeout(),
                sign_timeout: RemoteTlsSignerConfig::default_sign_timeout(),
            };

            QuicClientIdentity::RemoteTlsSigner(config)
        }
        None => QuicClientIdentity::LocalKeypair(tx_signer.insecure_clone()),
    };
    let quic_identity_pubkey = quic_identity.pubkey();

    let rpc_client = Arc::new(RpcClient::new_with_commitment(
        rpc_endpoint.clone(),
        CommitmentConfig::confirmed(),
    ));

    writeln!(out, "Using transaction signer: {}", tx_signer.pubkey()).expect("writeln");
    writeln!(out, "Using QUIC identity: {}", quic_identity_pubkey).expect("writeln");
    writeln!(out, "Using slot tracking: {:?}", args.slot_tracking_source).expect("writeln");
    let endpoints = Endpoints {
        rpc: rpc_endpoint,
        grpc: grpc_endpoint,
        grpc_x_token,
        ws: ws_endpoint,
    };
    let config = YellowstoneTpuSenderConfig {
        slot_tracking_source: args.slot_tracking_source.into(),
        ..Default::default()
    };

    let (callback_tx, mut callback_rx) = tokio::sync::mpsc::unbounded_channel();
    let NewYellowstoneTpuSender {
        mut sender,
        related_objects_jh: _,
    } = create_yellowstone_tpu_sender_with_callback_and_identity(
        config,
        quic_identity,
        endpoints,
        callback_tx,
    )
    .await
    .expect("tpu-sender");

    const LAMPORTS: u64 = 1000;

    let latest_blockhash = rpc_client
        .get_latest_blockhash()
        .await
        .expect("get_latest_blockhash");
    let signature = send_lamports(
        &mut sender,
        &tx_signer,
        &recipient_pubkey,
        LAMPORTS,
        latest_blockhash,
    )
    .await;

    let response = callback_rx
        .recv()
        .await
        .expect("receive tpu sender response");
    let resp = match response {
        TpuSenderResponse::TxSent(resp) => resp,
        other => panic!("unexpected tpu sender response: {other:?}"),
    };

    assert!(
        resp.tx_sig == signature,
        "unexpected tx signature in response"
    );

    writeln!(
        &mut out,
        "sent transaction with signature `{}` to validator `{}`",
        resp.tx_sig, resp.remote_peer_identity
    )
    .expect("writeln");
}
