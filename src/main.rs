#![allow(clippy::too_many_arguments)]

use crate::config::Config;
use crate::payments::PaymentTracker;
use anyhow::anyhow;
use bitcoin::hashes::hex::FromHex;
use bitcoin::hashes::{sha256, Hash};
use clap::Parser;
use ldk_server_client::client::LdkServerClient;
use ldk_server_client::error::{LdkServerError, LdkServerErrorCode};
use ldk_server_client::ldk_server_grpc::api::{
    Bolt11ReceiveRequest, Bolt11SendRequest, Bolt12ReceiveRequest, Bolt12SendRequest,
    GetBalancesRequest, GetNodeInfoRequest, GetPaymentDetailsRequest, ListPaymentsRequest,
    SpontaneousSendRequest,
};
use ldk_server_client::ldk_server_grpc::types::bolt11_invoice_description;
use ldk_server_client::ldk_server_grpc::types::payment_kind;
use ldk_server_client::ldk_server_grpc::types::{
    Bolt11InvoiceDescription as LdkBolt11InvoiceDescription, CustomTlvRecord,
    Network as LdkNetwork, Payment, PaymentDirection, PaymentStatus, RouteParametersConfig,
};
use ldk_server_client::{
    DEFAULT_MAX_CHANNEL_SATURATION_POWER_OF_HALF, DEFAULT_MAX_PATH_COUNT,
    DEFAULT_MAX_TOTAL_CLTV_EXPIRY_DELTA,
};
use lightning_invoice::{Bolt11Invoice, Bolt11InvoiceDescriptionRef};
use log::{debug, error, info};
use nostr::nips::nip04;
use nostr::nips::nip44;
use nostr::nips::nip47::*;
use nostr::{
    Event, EventBuilder, EventId, Filter, JsonUtil, Keys, Kind, SecretKey, Tag, Timestamp,
};
use nostr_sdk::{Client, RelayPoolNotification};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::{create_dir_all, read, File, OpenOptions};
use std::io::{BufReader, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{oneshot, Mutex, RwLock};
use tokio::{select, spawn};

mod config;
mod nwc321;
mod payments;

/// How long handled request IDs are remembered. Older requests are dropped.
const REPLAY_WINDOW_SECONDS: u64 = 24 * 60 * 60;
/// How long a request may take before it is abandoned.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// How long to wait for a payment to resolve. This is less than
/// `REQUEST_TIMEOUT`, so the client still gets a response.
const PAYMENT_TIMEOUT: Duration = Duration::from_secs(45);
/// How far back to fetch requests after a reconnect.
const RECONNECT_LOOKBACK_SECONDS: u64 = 5 * 60;
const ENCRYPTION_SCHEMES: &str = "nip44_v2 nip04";

const BAD_REQUEST: &str = "BAD_REQUEST";
const FEE_LIMIT_EXCEEDED: &str = "FEE_LIMIT_EXCEEDED";
const INSUFFICIENT_BALANCE: &str = "INSUFFICIENT_BALANCE";
const INTERNAL: &str = "INTERNAL";
const NOT_FOUND: &str = "NOT_FOUND";
const NOT_IMPLEMENTED: &str = "NOT_IMPLEMENTED";
const PAYMENT_FAILED: &str = "PAYMENT_FAILED";
const QUOTA_EXCEEDED: &str = "QUOTA_EXCEEDED";
const RESTRICTED: &str = "RESTRICTED";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    pretty_env_logger::try_init()?;
    let config: Config = Config::parse();
    let keys = get_keys(&config.keys_file);

    let cert = read(config.tls_cert_file())?;
    let ldk_client = LdkServerClient::new(config.ldk_server_url.clone(), config.macaroon(), &cert)
        .map_err(|e| anyhow!("failed to create LDK Server client: {e}"))?;

    if !config.recv_only() {
        // get_node_info needs the node:read permission. A least-privilege
        // macaroon may not have it, so do not fail startup over it.
        match ldk_client.get_node_info(GetNodeInfoRequest {}).await {
            Ok(node_info) => info!("Connected to LDK Server: {}", node_info.node_id),
            Err(e) if e.error_code == LdkServerErrorCode::AuthorizationError => {
                info!("Connected to LDK Server (get_node_info not permitted: {e})")
            }
            Err(e) => return Err(anyhow!("failed to get LDK Server node info: {e}")),
        }
    } else {
        info!("Connected to LDK Server")
    }

    let uri = NostrWalletConnectURI::new(
        keys.server_keys().public_key(),
        vec![config.relay.parse()?],
        keys.user_key.clone(),
        None,
    );
    // Print the URI directly to the terminal, not through the logging
    // framework. The URI holds a secret and must not go to log appenders
    // or aggregators.
    println!("\n{uri}\n");

    debug!("server pubkey: {}", keys.user_keys().public_key());

    // Set up a oneshot channel to handle shutdown signal
    let (tx, rx) = oneshot::channel();

    // Spawn a task to listen for shutdown signals
    spawn(async move {
        let mut term_signal = signal(SignalKind::terminate())
            .map_err(|e| error!("failed to install TERM signal handler: {e}"))
            .unwrap();
        let mut int_signal = signal(SignalKind::interrupt())
            .map_err(|e| {
                error!("failed to install INT signal handler: {e}");
            })
            .unwrap();

        select! {
            _ = term_signal.recv() => {
                debug!("Received SIGTERM");
            },
            _ = int_signal.recv() => {
                debug!("Received SIGINT");
            },
        }

        let _ = tx.send(());
    });

    let active_requests = Arc::new(RwLock::new(HashSet::new()));
    let active_requests_clone = active_requests.clone();
    spawn(async move {
        if let Err(e) = event_loop(&config, keys, ldk_client, active_requests_clone).await {
            error!("Error: {e}");
        }
    });

    rx.await?;

    info!("Shutting down...");
    // wait for active requests to complete
    loop {
        let requests = active_requests.read().await;
        if requests.is_empty() {
            break;
        }
        debug!("Waiting for {} requests to complete...", requests.len());
        drop(requests);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    Ok(())
}

async fn event_loop(
    config: &Config,
    keys: Nip47Keys,
    ldk_client: LdkServerClient,
    active_requests: Arc<RwLock<HashSet<EventId>>>,
) -> anyhow::Result<()> {
    let tracker = Arc::new(Mutex::new(PaymentTracker::new()));
    // Event IDs that were already processed. A relay can deliver the same
    // request more than once, and a replayed payment request would pay again.
    let handled_events = Arc::new(Mutex::new(HashMap::<EventId, Instant>::new()));
    let mut since = Timestamp::now();
    // loop in case we get disconnected
    loop {
        let client = Client::new(keys.server_keys());
        client.add_relay(config.relay.as_str()).await?;

        client.connect().await;

        // Publish the info event on every connection, in case the relay
        // dropped it.
        client.send_event(&info_event(config, &keys)?).await?;

        let subscription = Filter::new()
            .kinds(vec![Kind::WalletConnectRequest])
            .author(keys.user_keys().public_key())
            .pubkey(keys.server_keys().public_key())
            .since(since);

        client.subscribe(subscription, None).await?;

        info!("Listening for nip 47 requests...");

        let (tx, mut rx) = tokio::sync::watch::channel(());
        spawn(async move {
            tokio::time::sleep(Duration::from_secs(60 * 15)).await;
            tx.send_modify(|_| ())
        });

        let mut notifications = client.notifications();
        loop {
            select! {
                Ok(notification) = notifications.recv() => {
                    match notification {
                        RelayPoolNotification::Event { event, .. } => {
                            if event.kind == Kind::WalletConnectRequest
                                && event.pubkey == keys.user_keys().public_key()
                                && event.verify().is_ok()
                            {
                                // Drop events older than the replay window. A
                                // newer event that was processed before is in
                                // the handled-events cache below, so an old
                                // event can only be a replay or a backdated
                                // event.
                                let cutoff = Timestamp::now()
                                    .as_secs()
                                    .saturating_sub(REPLAY_WINDOW_SECONDS);
                                if event.created_at.as_secs() < cutoff {
                                    debug!("Ignoring old event: {}", event.id);
                                    continue;
                                }

                                // NIP-40: the client no longer wants an
                                // expired request to be done.
                                if event.is_expired() {
                                    debug!("Ignoring expired request: {}", event.id);
                                    continue;
                                }

                                // Drop events that were handled before.
                                let mut handled = handled_events.lock().await;
                                handled.retain(|_, seen_at| {
                                    seen_at.elapsed() < Duration::from_secs(REPLAY_WINDOW_SECONDS)
                                });
                                if handled.insert(event.id, Instant::now()).is_some() {
                                    debug!("Ignoring already handled event: {}", event.id);
                                    continue;
                                }
                                drop(handled);

                                debug!("Received event!");
                                let active_requests = active_requests.clone();
                                let keys = keys.clone();
                                let config = config.clone();
                                let client = client.clone();
                                let tracker = tracker.clone();
                                let ldk = ldk_client.clone();

                                spawn(async move {
                                    let event_id = event.id;
                                    let mut ar = active_requests.write().await;
                                    ar.insert(event_id);
                                    drop(ar);

                                    match tokio::time::timeout(
                                        REQUEST_TIMEOUT,
                                        handle_nwc_request(*event, keys, config, &client, tracker, ldk),
                                    )
                                    .await
                                    {
                                        Ok(Ok(_)) => {},
                                        Ok(Err(e)) => error!("Error processing request: {e}"),
                                        Err(e) => error!("Timeout error: {e}"),
                                    }

                                    // remove request from active requests
                                    let mut ar = active_requests.write().await;
                                    ar.remove(&event_id);
                                });
                            } else {
                                error!("Invalid event: {}", event.as_json());
                            }
                        }
                        RelayPoolNotification::Shutdown => {
                            info!("Relay pool shutdown");
                            break;
                        }
                        _ => {}
                    }
                }
                _ = rx.changed() => {
                    break;
                }
            }
        }

        client.disconnect().await;

        // A subscription that starts at "now" loses the requests that were
        // published while we reconnect. Look back a few minutes;
        // handled_events drops the requests that were already processed.
        since = Timestamp::from_secs(
            Timestamp::now()
                .as_secs()
                .saturating_sub(RECONNECT_LOOKBACK_SECONDS),
        );
    }
}

fn info_event(config: &Config, keys: &Nip47Keys) -> anyhow::Result<Event> {
    let content = advertised_methods(config).join(" ");
    Ok(EventBuilder::new(Kind::WalletConnectInfo, content)
        .tag(Tag::parse(["encryption", ENCRYPTION_SCHEMES])?)
        .sign_with_keys(&keys.server_keys())?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encryption {
    Nip04,
    Nip44,
}

/// Decrypt a request and detect its encryption scheme. NIP-04 payloads
/// contain "?iv="; anything else is treated as NIP-44 v2.
fn decrypt_request_content(
    keys: &Nip47Keys,
    content: &str,
) -> anyhow::Result<(String, Encryption)> {
    let user_pubkey = keys.user_keys().public_key();
    if content.contains("?iv=") {
        let decrypted = nip04::decrypt(&keys.server_key, &user_pubkey, content)?;
        Ok((decrypted, Encryption::Nip04))
    } else {
        let decrypted = nip44::decrypt(&keys.server_key, &user_pubkey, content)?;
        Ok((decrypted, Encryption::Nip44))
    }
}

/// Encrypt a response with the same scheme that the request used.
fn encrypt_content(scheme: Encryption, keys: &Nip47Keys, content: &str) -> anyhow::Result<String> {
    let user_pubkey = keys.user_keys().public_key();
    match scheme {
        Encryption::Nip04 => Ok(nip04::encrypt(&keys.server_key, &user_pubkey, content)?),
        Encryption::Nip44 => Ok(nip44::encrypt(
            &keys.server_key,
            &user_pubkey,
            content,
            nip44::Version::V2,
        )?),
    }
}

async fn handle_nwc_request(
    event: Event,
    keys: Nip47Keys,
    config: Config,
    client: &Client,
    tracker: Arc<Mutex<PaymentTracker>>,
    ldk: LdkServerClient,
) -> anyhow::Result<()> {
    let (decrypted, scheme) = decrypt_request_content(&keys, &event.content)?;

    // From here on, every request gets a response, so the client does not
    // wait until it times out.
    let raw: Value = match serde_json::from_str(&decrypted) {
        Ok(raw) => raw,
        Err(error) => {
            let content = error_response(
                "",
                NwcError::new(BAD_REQUEST, format!("Invalid request: {error}")),
            )?;
            return send_nwc_response(content, &event, &keys, client, None, scheme).await;
        }
    };
    let method_name = raw
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();

    if method_name == nwc321::PAY_METHOD || method_name == nwc321::RECEIVE_METHOD {
        let request = match serde_json::from_value::<nwc321::Request>(raw) {
            Ok(request) => request,
            Err(error) => {
                let content = error_response(
                    &method_name,
                    NwcError::new(BAD_REQUEST, format!("invalid request: {error}")),
                )?;
                return send_nwc_response(content, &event, &keys, client, None, scheme).await;
            }
        };
        return handle_nwc321_request(
            request, &event, &keys, &config, client, tracker, ldk, scheme,
        )
        .await;
    }

    if !Method::from_str(&method_name).is_ok_and(|method| METHODS.contains(&method)) {
        let content = error_response(
            &method_name,
            NwcError::new(
                NOT_IMPLEMENTED,
                format!("Method not implemented: {method_name}"),
            ),
        )?;
        return send_nwc_response(content, &event, &keys, client, None, scheme).await;
    }

    let req: Request = match Request::from_json(&decrypted) {
        Ok(req) => req,
        Err(error) => {
            let content = error_response(
                &method_name,
                NwcError::new(BAD_REQUEST, format!("Invalid params: {error}")),
            )?;
            return send_nwc_response(content, &event, &keys, client, None, scheme).await;
        }
    };

    debug!("Request params: {:?}", req.params);

    // split up the multis into their parts
    let parts = match req.params {
        RequestParams::MultiPayInvoice(params) => params
            .invoices
            .into_iter()
            .map(RequestParams::PayInvoice)
            .collect(),
        RequestParams::MultiPayKeysend(params) => params
            .keysends
            .into_iter()
            .map(RequestParams::PayKeysend)
            .collect::<Vec<_>>(),
        params => {
            return handle_nwc_params(
                params, req.method, &event, &keys, &config, client, tracker, ldk, scheme,
            )
            .await
        }
    };

    // Pay the parts in parallel. Each part gets its own response, and a slow
    // payment must not hold up the others until the request times out.
    let tasks = parts
        .into_iter()
        .map(|params| {
            let ldk = ldk.clone();
            let tracker = tracker.clone();
            let keys = keys.clone();
            let config = config.clone();
            let client = client.clone();
            let event = event.clone();
            spawn(async move {
                handle_nwc_params(
                    params, req.method, &event, &keys, &config, &client, tracker, ldk, scheme,
                )
                .await
            })
        })
        .collect::<Vec<_>>();
    for task in tasks {
        if let Err(e) = task.await? {
            error!("Error processing request: {e}");
        }
    }

    Ok(())
}

async fn handle_nwc_params(
    params: RequestParams,
    method: Method,
    event: &Event,
    keys: &Nip47Keys,
    config: &Config,
    client: &Client,
    tracker: Arc<Mutex<PaymentTracker>>,
    ldk: LdkServerClient,
    scheme: Encryption,
) -> anyhow::Result<()> {
    let d_tag = response_d_tag(&params, method);

    let content = if !check_nwc_permissions(config, method) {
        error_response(
            method.as_str(),
            NwcError::new(RESTRICTED, "Method not allowed."),
        )?
    } else {
        match nwc_result(params, config, &tracker, &ldk).await {
            Ok(result) => success_response(method, result, config)?,
            Err(error) => error_response(method.as_str(), error)?,
        }
    };

    send_nwc_response(content, event, keys, client, d_tag, scheme).await
}

/// The `d` tag of a payment response. NIP-47 asks for one on each response
/// to a multi request: the `id` of the part, or else the payment hash of the
/// invoice or the pubkey of the keysend.
fn response_d_tag(params: &RequestParams, method: Method) -> Option<Tag> {
    let multi = matches!(method, Method::MultiPayInvoice | Method::MultiPayKeysend);
    let id = match params {
        RequestParams::PayInvoice(params) => params.id.clone().or_else(|| {
            multi
                .then(|| Bolt11Invoice::from_str(&params.invoice).ok())
                .flatten()
                .map(|invoice| invoice.payment_hash().to_string())
        }),
        RequestParams::PayKeysend(params) => params
            .id
            .clone()
            .or_else(|| multi.then(|| params.pubkey.clone())),
        _ => None,
    };
    id.map(Tag::identifier)
}

async fn nwc_result(
    params: RequestParams,
    config: &Config,
    tracker: &Mutex<PaymentTracker>,
    ldk: &LdkServerClient,
) -> Result<ResponseResult, NwcError> {
    match params {
        RequestParams::PayInvoice(params) => {
            let invoice = Bolt11Invoice::from_str(&params.invoice)
                .map_err(|_| NwcError::new(BAD_REQUEST, "Failed to parse invoice"))?;
            pay_invoice(invoice, params.amount, config, tracker, ldk).await
        }
        RequestParams::PayKeysend(params) => pay_keysend(params, config, tracker, ldk).await,
        RequestParams::MakeInvoice(params) => {
            let description = ldk_invoice_description(params.description, params.description_hash)
                .map_err(|e| NwcError::new(BAD_REQUEST, e.to_string()))?;
            let res = ldk
                .bolt11_receive(Bolt11ReceiveRequest {
                    amount_msat: Some(params.amount),
                    description,
                    expiry_secs: params.expiry.unwrap_or(86_400) as u32,
                })
                .await
                .map_err(|e| ldk_error("Failed to create invoice", e))?;

            info!("Created invoice: {}", res.invoice);

            Ok(ResponseResult::MakeInvoice(MakeInvoiceResponse {
                invoice: res.invoice,
                payment_hash: Some(res.payment_hash),
                description: None,
                description_hash: None,
                preimage: None,
                amount: Some(params.amount),
                created_at: None,
                expires_at: None,
            }))
        }
        RequestParams::LookupInvoice(params) => lookup_invoice(params, ldk).await,
        RequestParams::GetBalance => {
            let balance: u64 = if config.recv_only() || config.daily_limit == 0 {
                let balances = ldk
                    .get_balances(GetBalancesRequest {})
                    .await
                    .map_err(|e| ldk_error("Failed to get balance", e))?;
                balances.total_lightning_balance_sats * 1_000
            } else {
                // calculate remaining balance based on daily limit
                let tracker = tracker.lock().await.sum_payments();
                (config.daily_limit * 1_000).saturating_sub(tracker)
            };

            info!("Current balance: {balance} msats");

            Ok(ResponseResult::GetBalance(GetBalanceResponse { balance }))
        }
        RequestParams::GetInfo => {
            info!("Getting info");
            let node_info = match ldk.get_node_info(GetNodeInfoRequest {}).await {
                Ok(node_info) => Some(node_info),
                // A least-privilege macaroon may not have node:read. Answer
                // without the node fields.
                Err(e) if e.error_code == LdkServerErrorCode::AuthorizationError => {
                    debug!("get_node_info not permitted: {e}");
                    None
                }
                Err(e) => return Err(ldk_error("Failed to get node info", e)),
            };
            let best_block = node_info
                .as_ref()
                .and_then(|info| info.current_best_block.clone());
            Ok(ResponseResult::GetInfo(GetInfoResponse {
                alias: node_info.as_ref().and_then(|info| info.node_alias.clone()),
                color: None,
                pubkey: node_info.as_ref().map(|info| info.node_id.clone()),
                network: node_info
                    .as_ref()
                    .map(|info| ldk_network_name(info.network)),
                block_height: best_block.as_ref().map(|block| block.height),
                block_hash: best_block.map(|block| block.block_hash),
                methods: methods(config),
                notifications: Vec::new(),
            }))
        }
        _ => Err(NwcError::new(NOT_IMPLEMENTED, "Method not implemented")),
    }
}

async fn lookup_invoice(
    params: LookupInvoiceRequest,
    ldk: &LdkServerClient,
) -> Result<ResponseResult, NwcError> {
    let mut invoice: Option<Bolt11Invoice> = None;
    let payment_hash: Vec<u8> = match params.payment_hash {
        None => match params.invoice {
            None => {
                return Err(NwcError::new(
                    BAD_REQUEST,
                    "Missing payment_hash or invoice",
                ))
            }
            Some(bolt11) => {
                let inv = Bolt11Invoice::from_str(&bolt11)
                    .map_err(|_| NwcError::new(BAD_REQUEST, "Failed to parse invoice"))?;
                invoice = Some(inv.clone());
                inv.payment_hash().as_byte_array().to_vec()
            }
        },
        Some(str) => FromHex::from_hex(&str)
            .map_err(|_| NwcError::new(BAD_REQUEST, "Invalid payment_hash"))?,
    };

    let res = find_payment_by_hash(ldk, &hex::encode(&payment_hash))
        .await
        .map_err(|e| ldk_error("Failed to look up payment", e))?
        .ok_or_else(|| NwcError::new(NOT_FOUND, "Invoice not found."))?;

    info!("Looked up payment: {}", res.payment_id);

    Ok(ResponseResult::LookupInvoice(lookup_invoice_response(
        &res,
        &payment_hash,
        invoice,
    )))
}

fn lookup_invoice_response(
    res: &Payment,
    payment_hash: &[u8],
    invoice: Option<Bolt11Invoice>,
) -> LookupInvoiceResponse {
    let (description, description_hash) = match invoice {
        Some(ref inv) => match inv.description() {
            Bolt11InvoiceDescriptionRef::Direct(desc) => (Some(desc.to_string()), None),
            Bolt11InvoiceDescriptionRef::Hash(hash) => (None, Some(hash.0.to_string())),
        },
        None => (None, None),
    };

    let preimage = payment_preimage(res);
    let status = payment_status(res);
    let transaction_type = payment_transaction_type(res);
    let state = status.map(payment_transaction_state);

    let settled_at = if status == Some(PaymentStatus::Succeeded) {
        Some(res.latest_update_timestamp)
    } else {
        None
    };

    let expires_at = invoice.as_ref().map(|inv| {
        Timestamp::from_secs(inv.duration_since_epoch().as_secs() + inv.expiry_time().as_secs())
    });

    LookupInvoiceResponse {
        transaction_type,
        state,
        invoice: invoice.map(|inv| inv.to_string()),
        description,
        description_hash,
        preimage,
        payment_hash: hex::encode(payment_hash),
        amount: res.amount_msat.unwrap_or(0),
        fees_paid: res.fee_paid_msat.unwrap_or(0),
        created_at: Timestamp::from_secs(res.latest_update_timestamp),
        expires_at,
        settled_at: settled_at.map(Timestamp::from_secs),
        metadata: None,
    }
}

async fn handle_nwc321_request(
    request: nwc321::Request,
    event: &Event,
    keys: &Nip47Keys,
    config: &Config,
    client: &Client,
    tracker: Arc<Mutex<PaymentTracker>>,
    ldk: LdkServerClient,
    scheme: Encryption,
) -> anyhow::Result<()> {
    let content = match request {
        nwc321::Request::Pay(request) => {
            let response = match handle_nwc321_pay(request, config, &tracker, &ldk).await {
                Ok(response) => nwc321::Response::success(nwc321::PAY_METHOD, response),
                Err(error) => {
                    nwc321::Response::error(nwc321::PAY_METHOD, error.code, error.message)
                }
            };
            serde_json::to_string(&response)?
        }
        nwc321::Request::Receive(request) => {
            let response = match handle_nwc321_receive(request, &ldk).await {
                Ok(response) => nwc321::Response::success(nwc321::RECEIVE_METHOD, response),
                Err(error) => {
                    nwc321::Response::error(nwc321::RECEIVE_METHOD, error.code, error.message)
                }
            };
            serde_json::to_string(&response)?
        }
    };

    send_nwc_response(content, event, keys, client, None, scheme).await
}

async fn handle_nwc321_pay(
    request: nwc321::PayRequest,
    config: &Config,
    tracker: &Mutex<PaymentTracker>,
    ldk: &LdkServerClient,
) -> Result<nwc321::PayResponse, NwcError> {
    if config.recv_only() {
        return Err(NwcError::new(RESTRICTED, "Method not allowed."));
    }

    let node_info = ldk
        .get_node_info(GetNodeInfoRequest {})
        .await
        .map_err(|e| ldk_error("failed to get node network", e))?;
    let network = bitcoin_network(node_info.network)
        .ok_or_else(|| NwcError::new(INTERNAL, "LDK Server returned an unknown Bitcoin network"))?;

    let max_fee = request.max_fee;
    let instruction = nwc321::select_payment_instruction(request, network)
        .await
        .map_err(|error| {
            let code = match error.code {
                nwc321::RequestErrorCode::BadRequest => BAD_REQUEST,
                nwc321::RequestErrorCode::UnsupportedPaymentInstruction => {
                    "UNSUPPORTED_PAYMENT_INSTRUCTION"
                }
                nwc321::RequestErrorCode::UnsupportedNetwork => "UNSUPPORTED_NETWORK",
            };
            NwcError::new(code, error.message)
        })?;
    if let nwc321::SelectedInstruction::Bolt11 { invoice, .. } = &instruction {
        if invoice.is_expired() {
            return Err(NwcError::new(BAD_REQUEST, "Invoice has expired."));
        }
    }

    let amount_msat = instruction.amount_msat();
    reserve_payment(config, tracker, amount_msat).await?;

    let instruction_type = instruction.instruction_type();
    let created_at = Timestamp::now().as_secs();
    let route_parameters = Some(route_parameters(config.max_fee, max_fee));
    // ldk-node uses the payment hash as the ID of a BOLT11 payment.
    let existing_payment_id = match &instruction {
        nwc321::SelectedInstruction::Bolt11 { invoice, .. } => {
            Some(hex::encode(invoice.payment_hash().as_byte_array()))
        }
        nwc321::SelectedInstruction::Bolt12 { .. } => None,
    };
    let sent = match instruction {
        nwc321::SelectedInstruction::Bolt11 {
            invoice,
            amount_msat,
        } => {
            let invoice_amount = invoice.amount_milli_satoshis();
            ldk.bolt11_send(Bolt11SendRequest {
                invoice: invoice.to_string(),
                amount_msat: invoice_amount.is_none().then_some(amount_msat),
                route_parameters,
            })
            .await
            .map(|response| response.payment_id)
        }
        nwc321::SelectedInstruction::Bolt12 {
            offer,
            amount_msat,
            payer_note,
        } => ldk
            .bolt12_send(Bolt12SendRequest {
                offer,
                amount_msat: Some(amount_msat),
                quantity: None,
                payer_note,
                route_parameters,
            })
            .await
            .map(|response| response.payment_id),
    };

    let payment = finish_payment(
        ldk,
        tracker,
        amount_msat,
        sent,
        existing_payment_id,
        max_fee.is_some(),
    )
    .await?;

    info!(
        "paid BIP-321 {} instruction: {}",
        instruction_type, payment.payment_id
    );
    Ok(nwc321::PayResponse {
        transaction_id: payment.payment_id.clone(),
        state: "settled",
        instruction_type,
        amount: payment.amount_msat.unwrap_or(amount_msat),
        fees_paid: payment.fee_paid_msat.unwrap_or(0),
        payment_hash: payment_hash(&payment),
        preimage: payment_preimage(&payment),
        created_at,
        settled_at: Some(payment.latest_update_timestamp),
    })
}

async fn handle_nwc321_receive(
    request: nwc321::ReceiveRequest,
    ldk: &LdkServerClient,
) -> Result<nwc321::ReceiveResponse, NwcError> {
    if request.amount == Some(0) {
        return Err(NwcError::new(
            BAD_REQUEST,
            "amount must be greater than zero",
        ));
    }

    let response = ldk
        .bolt12_receive(Bolt12ReceiveRequest {
            description: request.description.unwrap_or_default(),
            amount_msat: request.amount,
            expiry_secs: None,
            quantity: None,
        })
        .await
        .map_err(|e| ldk_error("failed to create BOLT12 offer", e))?;

    info!(
        "Created BIP-321 payment URI for offer {}",
        response.offer_id
    );
    Ok(nwc321::ReceiveResponse {
        bip321: nwc321::bip321_offer_uri(&response.offer),
        transaction_id: None,
    })
}

/// Atomically check the payment limits and reserve the amount.
async fn reserve_payment(
    config: &Config,
    tracker: &Mutex<PaymentTracker>,
    amount_msat: u64,
) -> Result<(), NwcError> {
    let mut tracker = tracker.lock().await;
    if config.max_amount > 0 && amount_msat > config.max_amount.saturating_mul(1_000) {
        Err(NwcError::new(QUOTA_EXCEEDED, "Payment amount too high."))
    } else if config.daily_limit > 0
        && tracker.sum_payments().saturating_add(amount_msat)
            > config.daily_limit.saturating_mul(1_000)
    {
        Err(NwcError::new(QUOTA_EXCEEDED, "Daily limit exceeded."))
    } else {
        tracker.add_payment(amount_msat);
        Ok(())
    }
}

/// An NWC error response.
#[derive(Debug)]
struct NwcError {
    code: &'static str,
    message: String,
}

impl NwcError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        NwcError {
            code,
            message: message.into(),
        }
    }
}

/// The error for an LDK Server call that does not send a payment.
fn ldk_error(context: &str, error: LdkServerError) -> NwcError {
    let code = match error.error_code {
        LdkServerErrorCode::InvalidRequestError => BAD_REQUEST,
        LdkServerErrorCode::AuthorizationError => RESTRICTED,
        _ => INTERNAL,
    };
    NwcError::new(code, format!("{context}: {}", error.message))
}

fn success_response(
    method: Method,
    result: ResponseResult,
    config: &Config,
) -> anyhow::Result<String> {
    let content = Response {
        result_type: method,
        error: None,
        result: Some(result),
    };
    if method == Method::GetInfo {
        let mut value = serde_json::to_value(&content)?;
        value["result"]["methods"] = serde_json::to_value(advertised_methods(config))?;
        Ok(serde_json::to_string(&value)?)
    } else {
        Ok(content.as_json())
    }
}

fn error_response(result_type: &str, error: NwcError) -> anyhow::Result<String> {
    let response = nwc321::Response::<Value>::error(result_type, error.code, error.message);
    Ok(serde_json::to_string(&response)?)
}

async fn send_nwc_response(
    content: String,
    event: &Event,
    keys: &Nip47Keys,
    client: &Client,
    d_tag: Option<Tag>,
    scheme: Encryption,
) -> anyhow::Result<()> {
    let encrypted = encrypt_content(scheme, keys, &content)?;
    let p_tag = Tag::public_key(event.pubkey);
    let e_tag = Tag::event(event.id);
    let tags = match d_tag {
        None => vec![p_tag, e_tag],
        Some(d_tag) => vec![p_tag, e_tag, d_tag],
    };
    let response = EventBuilder::new(Kind::WalletConnectResponse, encrypted)
        .tags(tags)
        .sign_with_keys(&keys.server_keys())?;

    client.send_event(&response).await?;

    Ok(())
}

async fn pay_invoice(
    invoice: Bolt11Invoice,
    amount_msat: Option<u64>,
    config: &Config,
    tracker: &Mutex<PaymentTracker>,
    ldk: &LdkServerClient,
) -> Result<ResponseResult, NwcError> {
    debug!("paying invoice: {invoice}");

    if invoice.is_expired() {
        return Err(NwcError::new(BAD_REQUEST, "Invoice has expired."));
    }
    let msats = invoice.amount_milli_satoshis().or(amount_msat).unwrap_or(0);
    if msats == 0 {
        return Err(NwcError::new(
            BAD_REQUEST,
            "An amount is required for an invoice without one.",
        ));
    }

    reserve_payment(config, tracker, msats).await?;

    let sent = ldk
        .bolt11_send(Bolt11SendRequest {
            invoice: invoice.to_string(),
            // Only pay the requested amount when the invoice has none, so the
            // payment never exceeds the reserved amount.
            amount_msat: invoice.amount_milli_satoshis().is_none().then_some(msats),
            route_parameters: Some(route_parameters(config.max_fee, None)),
        })
        .await
        .map(|res| res.payment_id);

    // ldk-node uses the payment hash as the ID of a BOLT11 payment.
    let payment_id = hex::encode(invoice.payment_hash().as_byte_array());
    let payment = finish_payment(ldk, tracker, msats, sent, Some(payment_id), false).await?;

    info!("paid invoice: {}", invoice.payment_hash());

    let preimage = payment_preimage(&payment)
        .ok_or_else(|| NwcError::new(INTERNAL, "payment succeeded but no preimage was returned"))?;
    Ok(ResponseResult::PayInvoice(PayInvoiceResponse {
        preimage,
        fees_paid: payment.fee_paid_msat,
    }))
}

async fn pay_keysend(
    params: PayKeysendRequest,
    config: &Config,
    tracker: &Mutex<PaymentTracker>,
    ldk: &LdkServerClient,
) -> Result<ResponseResult, NwcError> {
    let msats = params.amount;

    // Validate the request before any budget is reserved. A bad request must
    // not hold the reserved amount for a day.
    let pubkey = bitcoin::secp256k1::PublicKey::from_str(&params.pubkey)
        .map_err(|_| NwcError::new(BAD_REQUEST, format!("Invalid pubkey: {}", params.pubkey)))?;
    let custom_tlvs = custom_tlv_records(params.tlv_records)?;
    if params
        .preimage
        .as_ref()
        .is_some_and(|preimage| <[u8; 32]>::from_hex(preimage).is_err())
    {
        return Err(NwcError::new(BAD_REQUEST, "Invalid preimage"));
    }
    if msats == 0 {
        return Err(NwcError::new(
            BAD_REQUEST,
            "amount must be greater than zero",
        ));
    }

    reserve_payment(config, tracker, msats).await?;

    debug!("paying keysend to {pubkey} for {msats}msats");

    // ldk-node uses the payment hash as the ID of a keysend payment. Only a
    // caller-provided preimage can repeat an earlier payment.
    let existing_payment_id = params.preimage.as_ref().map(|preimage| {
        let preimage = <[u8; 32]>::from_hex(preimage).expect("preimage was validated");
        hex::encode(sha256::Hash::hash(&preimage).as_byte_array())
    });

    let sent = ldk
        .spontaneous_send(SpontaneousSendRequest {
            amount_msat: msats,
            node_id: pubkey.to_string(),
            route_parameters: Some(route_parameters(config.max_fee, None)),
            custom_tlvs,
            preimage: params.preimage,
        })
        .await
        .map(|res| res.payment_id);

    let payment = finish_payment(ldk, tracker, msats, sent, existing_payment_id, false).await?;

    info!("paid keysend to {pubkey} for {msats}msats");

    let preimage = payment_preimage(&payment)
        .ok_or_else(|| NwcError::new(INTERNAL, "payment succeeded but no preimage was returned"))?;
    Ok(ResponseResult::PayKeysend(PayKeysendResponse {
        preimage,
        fees_paid: payment.fee_paid_msat,
    }))
}

/// Convert NWC keysend TLV records for LDK Server. LDK only accepts unique
/// types in the custom range, at or above 2^16.
fn custom_tlv_records(records: Vec<KeysendTLVRecord>) -> Result<Vec<CustomTlvRecord>, NwcError> {
    let mut types = HashSet::new();
    records
        .into_iter()
        .map(|record| {
            if record.tlv_type < 1 << 16 {
                return Err(NwcError::new(
                    BAD_REQUEST,
                    format!("TLV type {} is not a custom type", record.tlv_type),
                ));
            }
            if !types.insert(record.tlv_type) {
                return Err(NwcError::new(
                    BAD_REQUEST,
                    format!("Duplicate TLV type {}", record.tlv_type),
                ));
            }
            let value = hex::decode(&record.value).map_err(|_| {
                NwcError::new(
                    BAD_REQUEST,
                    format!("TLV value for type {} is not hex", record.tlv_type),
                )
            })?;
            Ok(CustomTlvRecord {
                type_num: record.tlv_type,
                value: value.into(),
            })
        })
        .collect()
}

/// Wait for a payment that LDK Server was asked to send and return it once
/// it succeeded. The reserved budget is released only when nothing was paid.
/// A payment that is still pending, or whose state is not known, keeps its
/// reservation because it can still succeed.
///
/// `existing_payment_id` is the ID that an earlier payment for the same hash
/// has. If LDK Server refuses the payment because that payment is pending or
/// has succeeded, wait for it instead, so a client that retries gets the
/// result of the first payment.
async fn finish_payment(
    ldk: &LdkServerClient,
    tracker: &Mutex<PaymentTracker>,
    amount_msat: u64,
    sent: Result<String, LdkServerError>,
    existing_payment_id: Option<String>,
    fee_limited: bool,
) -> Result<Payment, NwcError> {
    let (payment_id, reserved) = match sent {
        Ok(payment_id) => (payment_id, true),
        Err(error) => match existing_payment_id {
            Some(payment_id) if is_existing_payment(&error) => {
                // This request sends nothing new. If the earlier payment came
                // through this service, it holds its own reservation.
                tracker.lock().await.remove_payment(amount_msat);
                info!("payment {payment_id} already exists");
                (payment_id, false)
            }
            _ => {
                if is_rejected_before_sending(&error) {
                    tracker.lock().await.remove_payment(amount_msat);
                }
                return Err(send_error(&error, fee_limited));
            }
        },
    };

    let payment = wait_for_payment(ldk, &payment_id)
        .await
        .map_err(|e| NwcError::new(PAYMENT_FAILED, format!("Failed to get payment result: {e}")))?;

    match payment_status(&payment) {
        Some(PaymentStatus::Succeeded) => Ok(payment),
        Some(PaymentStatus::Failed) => {
            if reserved {
                tracker.lock().await.remove_payment(amount_msat);
            }
            Err(NwcError::new(PAYMENT_FAILED, "Payment failed."))
        }
        _ => Err(NwcError::new(
            PAYMENT_FAILED,
            "Payment is still pending. Check its state later with lookup_invoice.",
        )),
    }
}

/// ldk-node refuses a payment when a payment for the same hash is pending or
/// has succeeded. LDK Server only exposes this through the message.
fn is_existing_payment(error: &LdkServerError) -> bool {
    error.error_code == LdkServerErrorCode::LightningError
        && error
            .message
            .to_ascii_lowercase()
            .contains("already been initiated")
}

/// LDK Server checks and routes a payment before the send call returns, so
/// these errors mean that nothing was sent. Server and connection errors
/// are not included: the payment can be in flight even though the call
/// failed.
fn is_rejected_before_sending(error: &LdkServerError) -> bool {
    matches!(
        error.error_code,
        LdkServerErrorCode::InvalidRequestError
            | LdkServerErrorCode::AuthError
            | LdkServerErrorCode::AuthorizationError
            | LdkServerErrorCode::LightningError
    )
}

/// The error for a payment that LDK Server did not accept. Failures where
/// nothing was sent get a specific code, so the client knows that.
/// `fee_limited` is true if the client set a fee limit.
fn send_error(error: &LdkServerError, fee_limited: bool) -> NwcError {
    // LDK Server only exposes these ldk-node errors through their message.
    let message = error.message.to_ascii_lowercase();
    let code = match error.error_code {
        LdkServerErrorCode::InvalidRequestError => BAD_REQUEST,
        LdkServerErrorCode::AuthError => INTERNAL,
        LdkServerErrorCode::AuthorizationError => RESTRICTED,
        LdkServerErrorCode::LightningError if message.contains("funds are insufficient") => {
            INSUFFICIENT_BALANCE
        }
        // ldk-node also refuses TLV types that the protocol has since
        // standardized, such as the keysend preimage type.
        LdkServerErrorCode::LightningError if message.contains("custom tlvs") => BAD_REQUEST,
        // ldk-node reports a payment that found no route this way.
        LdkServerErrorCode::LightningError
            if fee_limited && message.contains("failed to send the given payment") =>
        {
            FEE_LIMIT_EXCEEDED
        }
        _ => PAYMENT_FAILED,
    };
    if code == FEE_LIMIT_EXCEEDED {
        NwcError::new(code, "No route was found within the fee limit.")
    } else {
        NwcError::new(code, format!("Failed to send payment: {}", error.message))
    }
}

/// The routing parameters with the fee limit: the configured limit in sats,
/// lowered to the limit the client requested in msats, if any.
fn route_parameters(
    max_fee_sats: u64,
    requested_max_fee_msat: Option<u64>,
) -> RouteParametersConfig {
    let limit = max_fee_sats.saturating_mul(1_000);
    let limit = requested_max_fee_msat.map_or(limit, |requested| limit.min(requested));
    RouteParametersConfig {
        max_total_routing_fee_msat: Some(limit),
        max_total_cltv_expiry_delta: DEFAULT_MAX_TOTAL_CLTV_EXPIRY_DELTA,
        max_path_count: DEFAULT_MAX_PATH_COUNT,
        max_channel_saturation_power_of_half: DEFAULT_MAX_CHANNEL_SATURATION_POWER_OF_HALF,
    }
}

fn ldk_invoice_description(
    description: Option<String>,
    description_hash: Option<String>,
) -> anyhow::Result<Option<LdkBolt11InvoiceDescription>> {
    match (description, description_hash) {
        (Some(description), None) => Ok(Some(LdkBolt11InvoiceDescription {
            kind: Some(bolt11_invoice_description::Kind::Direct(description)),
        })),
        (None, Some(description_hash)) => Ok(Some(LdkBolt11InvoiceDescription {
            kind: Some(bolt11_invoice_description::Kind::Hash(description_hash)),
        })),
        (None, None) => Ok(None),
        (Some(_), Some(_)) => Err(anyhow!(
            "Only one of description and description_hash can be provided"
        )),
    }
}

/// Wait until a payment resolves, or until `PAYMENT_TIMEOUT` has passed.
/// Requests time out after `REQUEST_TIMEOUT`, so this leaves time to answer.
async fn wait_for_payment(ldk: &LdkServerClient, payment_id: &str) -> anyhow::Result<Payment> {
    let deadline = Instant::now() + PAYMENT_TIMEOUT;
    loop {
        let res = ldk
            .get_payment_details(GetPaymentDetailsRequest {
                payment_id: payment_id.to_string(),
            })
            .await?;
        let timed_out = Instant::now() >= deadline;
        match res.payment {
            Some(payment)
                if timed_out || payment_status(&payment) != Some(PaymentStatus::Pending) =>
            {
                return Ok(payment)
            }
            None if timed_out => return Err(anyhow!("payment {payment_id} was not found")),
            _ => tokio::time::sleep(Duration::from_secs(1)).await,
        }
    }
}

async fn find_payment_by_hash(
    ldk: &LdkServerClient,
    payment_hash: &str,
) -> Result<Option<Payment>, LdkServerError> {
    let mut page_token = None;
    loop {
        let res = ldk
            .list_payments(ListPaymentsRequest { page_token })
            .await?;

        if let Some(payment) = res
            .payments
            .into_iter()
            .find(|payment| payment_hash_matches(payment, payment_hash))
        {
            return Ok(Some(payment));
        }

        match res.next_page_token {
            Some(next_page_token) => page_token = Some(next_page_token),
            None => return Ok(None),
        }
    }
}

fn payment_hash_matches(payment: &Payment, payment_hash: &str) -> bool {
    match payment.kind.as_ref().and_then(|kind| kind.kind.as_ref()) {
        Some(payment_kind::Kind::Bolt11(bolt11)) => bolt11.hash == payment_hash,
        Some(payment_kind::Kind::Spontaneous(spontaneous)) => spontaneous.hash == payment_hash,
        _ => false,
    }
}

fn payment_preimage(payment: &Payment) -> Option<String> {
    match payment.kind.as_ref().and_then(|kind| kind.kind.as_ref()) {
        Some(payment_kind::Kind::Bolt11(bolt11)) => bolt11.preimage.clone(),
        Some(payment_kind::Kind::Bolt12Offer(bolt12)) => bolt12.preimage.clone(),
        Some(payment_kind::Kind::Bolt12Refund(bolt12)) => bolt12.preimage.clone(),
        Some(payment_kind::Kind::Spontaneous(spontaneous)) => spontaneous.preimage.clone(),
        _ => None,
    }
}

fn payment_hash(payment: &Payment) -> Option<String> {
    match payment.kind.as_ref().and_then(|kind| kind.kind.as_ref()) {
        Some(payment_kind::Kind::Bolt11(bolt11)) => Some(bolt11.hash.clone()),
        Some(payment_kind::Kind::Bolt12Offer(bolt12)) => bolt12.hash.clone(),
        Some(payment_kind::Kind::Bolt12Refund(bolt12)) => bolt12.hash.clone(),
        Some(payment_kind::Kind::Spontaneous(spontaneous)) => Some(spontaneous.hash.clone()),
        _ => None,
    }
}

fn payment_status(payment: &Payment) -> Option<PaymentStatus> {
    PaymentStatus::from_i32(payment.status)
}

fn payment_transaction_type(payment: &Payment) -> Option<TransactionType> {
    match PaymentDirection::from_i32(payment.direction) {
        Some(PaymentDirection::Inbound) => Some(TransactionType::Incoming),
        Some(PaymentDirection::Outbound) => Some(TransactionType::Outgoing),
        None => None,
    }
}

fn payment_transaction_state(status: PaymentStatus) -> TransactionState {
    match status {
        PaymentStatus::Pending => TransactionState::Pending,
        PaymentStatus::Succeeded => TransactionState::Settled,
        PaymentStatus::Failed => TransactionState::Failed,
    }
}

fn bitcoin_network(network: i32) -> Option<bitcoin::Network> {
    match LdkNetwork::from_i32(network) {
        Some(LdkNetwork::Bitcoin) => Some(bitcoin::Network::Bitcoin),
        Some(LdkNetwork::Testnet) => Some(bitcoin::Network::Testnet),
        Some(LdkNetwork::Testnet4) => Some(bitcoin::Network::Testnet4),
        Some(LdkNetwork::Signet) => Some(bitcoin::Network::Signet),
        Some(LdkNetwork::Regtest) => Some(bitcoin::Network::Regtest),
        None => None,
    }
}

fn ldk_network_name(network: i32) -> String {
    match LdkNetwork::from_i32(network) {
        Some(LdkNetwork::Bitcoin) => "bitcoin",
        Some(LdkNetwork::Testnet) => "testnet",
        Some(LdkNetwork::Testnet4) => "testnet4",
        Some(LdkNetwork::Signet) => "signet",
        Some(LdkNetwork::Regtest) => "regtest",
        None => "",
    }
    .to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct Nip47Keys {
    #[serde(serialize_with = "serialize_secret_key")]
    server_key: SecretKey,
    #[serde(serialize_with = "serialize_secret_key")]
    user_key: SecretKey,
}

fn serialize_secret_key<S>(secret_key: &SecretKey, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&secret_key.to_secret_hex())
}

impl Nip47Keys {
    fn generate() -> Self {
        let server_key = Keys::generate();
        let user_key = Keys::generate();

        Nip47Keys {
            server_key: server_key.secret_key().clone(),
            user_key: user_key.secret_key().clone(),
        }
    }

    fn server_keys(&self) -> Keys {
        Keys::new(self.server_key.clone())
    }

    fn user_keys(&self) -> Keys {
        Keys::new(self.user_key.clone())
    }
}

fn get_keys(keys_file: &str) -> Nip47Keys {
    let path = Path::new(keys_file);
    match File::open(path) {
        Ok(file) => {
            warn_on_permissive_keys_file(keys_file, &file);
            let reader = BufReader::new(file);
            serde_json::from_reader(reader).expect("Could not parse JSON")
        }
        Err(_) => {
            let keys = Nip47Keys::generate();
            write_keys(keys, path)
        }
    }
}

// The keys file holds the full NWC secret. Warn if other users can read it.
fn warn_on_permissive_keys_file(keys_file: &str, file: &File) {
    if let Ok(metadata) = file.metadata() {
        if metadata.mode() & 0o077 != 0 {
            error!("{keys_file} is readable by other users; run: chmod 600 {keys_file}");
        }
    }
}

fn write_keys(keys: Nip47Keys, path: &Path) -> Nip47Keys {
    let json_str = serde_json::to_string(&keys).expect("Could not serialize data");

    if let Some(parent) = path.parent() {
        create_dir_all(parent).expect("Could not create directory");
    }

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .expect("Could not create file");
    file.write_all(json_str.as_bytes())
        .expect("Could not write to file");

    keys
}

const METHODS: [Method; 8] = [
    Method::GetInfo,
    Method::MakeInvoice,
    Method::GetBalance,
    Method::LookupInvoice,
    Method::PayInvoice,
    Method::MultiPayInvoice,
    Method::PayKeysend,
    Method::MultiPayKeysend,
];

const RECV_ONLY_METHODS: [Method; 4] = [
    Method::GetInfo,
    Method::MakeInvoice,
    Method::GetBalance,
    Method::LookupInvoice,
];

fn methods(config: &Config) -> Vec<Method> {
    if config.recv_only() {
        RECV_ONLY_METHODS.to_vec()
    } else {
        METHODS.to_vec()
    }
}

fn advertised_methods(config: &Config) -> Vec<String> {
    let mut methods = methods(config)
        .into_iter()
        .map(|method| method.to_string())
        .collect::<Vec<_>>();
    if !config.recv_only() {
        methods.push(nwc321::PAY_METHOD.to_string());
    }
    methods.push(nwc321::RECEIVE_METHOD.to_string());
    methods
}

fn check_nwc_permissions(config: &Config, method: Method) -> bool {
    methods(config).contains(&method)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_request_encryption_scheme() {
        let keys = Nip47Keys::generate();
        let user_pubkey = keys.user_keys().public_key();
        let content = r#"{"method":"get_balance","params":{}}"#;

        let encrypted = nip04::encrypt(&keys.server_key, &user_pubkey, content).unwrap();
        let (decrypted, scheme) = decrypt_request_content(&keys, &encrypted).unwrap();
        assert_eq!(decrypted, content);
        assert_eq!(scheme, Encryption::Nip04);

        let encrypted =
            nip44::encrypt(&keys.server_key, &user_pubkey, content, nip44::Version::V2).unwrap();
        let (decrypted, scheme) = decrypt_request_content(&keys, &encrypted).unwrap();
        assert_eq!(decrypted, content);
        assert_eq!(scheme, Encryption::Nip44);
    }

    #[test]
    fn encrypts_responses_with_the_request_scheme() {
        let keys = Nip47Keys::generate();
        let content = r#"{"result_type":"get_balance"}"#;

        for scheme in [Encryption::Nip04, Encryption::Nip44] {
            let encrypted = encrypt_content(scheme, &keys, content).unwrap();
            let (decrypted, detected) = decrypt_request_content(&keys, &encrypted).unwrap();
            assert_eq!(decrypted, content);
            assert_eq!(detected, scheme);
        }
    }

    #[test]
    fn writes_keys_file_with_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("nwc-keys-test-{}", std::process::id()));
        let path = dir.join("keys.json");
        write_keys(Nip47Keys::generate(), &path);

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reads_legacy_key_files_with_sent_info() {
        let expected = Nip47Keys::generate();
        let json = serde_json::json!({
            "server_key": expected.server_key.to_secret_hex(),
            "user_key": expected.user_key.to_secret_hex(),
            "sent_info_content": "get_info pay_invoice",
        });
        let keys: Nip47Keys = serde_json::from_value(json).unwrap();
        assert_eq!(keys.server_key, expected.server_key);
        assert_eq!(keys.user_key, expected.user_key);
    }

    #[test]
    fn lowers_fee_limit_to_requested_max_fee() {
        let limit = |max_fee_sats, requested| {
            route_parameters(max_fee_sats, requested).max_total_routing_fee_msat
        };
        assert_eq!(limit(1_000, None), Some(1_000_000));
        assert_eq!(limit(1_000, Some(1_500)), Some(1_500));
        assert_eq!(limit(1_000, Some(2_000_000)), Some(1_000_000));
        assert_eq!(limit(u64::MAX, None), Some(u64::MAX));
    }

    #[test]
    fn classifies_send_errors() {
        let lightning =
            |message: &str| LdkServerError::new(LdkServerErrorCode::LightningError, message);
        let insufficient =
            lightning("The available funds are insufficient to complete the given operation.");
        let no_route = lightning("Failed to send the given payment.");
        let duplicate = lightning("A payment with the given hash has already been initiated.");
        let invalid = LdkServerError::new(
            LdkServerErrorCode::InvalidRequestError,
            "The given invoice is invalid.",
        );
        let internal = LdkServerError::new(
            LdkServerErrorCode::InternalServerError,
            "Failed to persist.",
        );
        let network = LdkServerError::new(LdkServerErrorCode::InternalError, "connection reset");

        assert_eq!(send_error(&insufficient, false).code, INSUFFICIENT_BALANCE);
        assert_eq!(send_error(&no_route, false).code, PAYMENT_FAILED);
        assert_eq!(send_error(&no_route, true).code, FEE_LIMIT_EXCEEDED);
        assert_eq!(send_error(&duplicate, false).code, PAYMENT_FAILED);
        assert_eq!(send_error(&invalid, false).code, BAD_REQUEST);
        assert_eq!(send_error(&internal, false).code, PAYMENT_FAILED);

        let bad_tlvs = lightning("Failed to construct payment with custom TLVs.");
        assert_eq!(send_error(&bad_tlvs, false).code, BAD_REQUEST);

        assert!(is_existing_payment(&duplicate));
        for error in [&insufficient, &no_route, &invalid, &internal] {
            assert!(!is_existing_payment(error), "{error}");
        }

        for error in [&insufficient, &no_route, &duplicate, &invalid] {
            assert!(is_rejected_before_sending(error), "{error}");
        }
        // The payment can be in flight, so its budget stays reserved.
        assert!(!is_rejected_before_sending(&internal));
        assert!(!is_rejected_before_sending(&network));
    }

    #[test]
    fn converts_keysend_tlv_records() {
        let record = |tlv_type, value: &str| KeysendTLVRecord {
            tlv_type,
            value: value.to_string(),
        };

        let records =
            custom_tlv_records(vec![record(696969, "0102"), record(1 << 16, "")]).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].type_num, 696969);
        assert_eq!(records[0].value.as_ref(), &[1, 2]);
        assert_eq!(records[1].type_num, 1 << 16);
        assert!(records[1].value.is_empty());

        let code = |records| custom_tlv_records(records).unwrap_err().code;
        assert_eq!(code(vec![record(7, "00")]), BAD_REQUEST);
        assert_eq!(code(vec![record(696969, "zz")]), BAD_REQUEST);
        assert_eq!(
            code(vec![record(696969, "00"), record(696969, "01")]),
            BAD_REQUEST
        );
    }

    #[test]
    fn tags_multi_responses_with_part_ids() {
        let keysend = |id: Option<&str>| {
            RequestParams::PayKeysend(PayKeysendRequest {
                id: id.map(str::to_string),
                amount: 1_000,
                pubkey: "02abc".to_string(),
                preimage: None,
                tlv_records: Vec::new(),
            })
        };
        let d = |params: &RequestParams, method| {
            response_d_tag(params, method).map(|tag| tag.content().unwrap().to_string())
        };

        assert_eq!(
            d(&keysend(Some("a")), Method::PayKeysend),
            Some("a".to_string())
        );
        assert_eq!(d(&keysend(None), Method::PayKeysend), None);
        assert_eq!(
            d(&keysend(Some("a")), Method::MultiPayKeysend),
            Some("a".to_string())
        );
        assert_eq!(
            d(&keysend(None), Method::MultiPayKeysend),
            Some("02abc".to_string())
        );
    }

    #[test]
    fn advertises_nwc321_methods_according_to_permissions() {
        let config = Config::try_parse_from(["nwc-ldk", "--relay", "wss://relay.example"]).unwrap();
        let advertised = advertised_methods(&config);
        assert!(advertised.contains(&nwc321::PAY_METHOD.to_string()));
        assert!(advertised.contains(&nwc321::RECEIVE_METHOD.to_string()));

        let recv_only =
            Config::try_parse_from(["nwc-ldk", "--relay", "wss://relay.example", "--recv-only"])
                .unwrap();
        let advertised = advertised_methods(&recv_only);
        assert!(!advertised.contains(&nwc321::PAY_METHOD.to_string()));
        assert!(advertised.contains(&nwc321::RECEIVE_METHOD.to_string()));
    }

    #[test]
    fn lookup_invoice_response_sets_direction_and_state() {
        let make_payment = |direction: PaymentDirection, status: PaymentStatus| Payment {
            payment_id: "01".repeat(32),
            kind: None,
            amount_msat: Some(1_000),
            fee_paid_msat: Some(5),
            direction: direction as i32,
            status: status as i32,
            latest_update_timestamp: 1_700_000_000,
        };
        let hash = [0xab; 32];

        let incoming_settled = lookup_invoice_response(
            &make_payment(PaymentDirection::Inbound, PaymentStatus::Succeeded),
            &hash,
            None,
        );
        assert_eq!(
            incoming_settled.transaction_type,
            Some(TransactionType::Incoming)
        );
        assert_eq!(incoming_settled.state, Some(TransactionState::Settled));
        assert_eq!(
            incoming_settled.settled_at,
            Some(Timestamp::from_secs(1_700_000_000))
        );
        let serialized = serde_json::to_value(&incoming_settled).unwrap();
        assert_eq!(serialized["type"], "incoming");
        assert_eq!(serialized["state"], "settled");

        let incoming_pending = lookup_invoice_response(
            &make_payment(PaymentDirection::Inbound, PaymentStatus::Pending),
            &hash,
            None,
        );
        assert_eq!(
            incoming_pending.transaction_type,
            Some(TransactionType::Incoming)
        );
        assert_eq!(incoming_pending.state, Some(TransactionState::Pending));
        assert_eq!(incoming_pending.settled_at, None);

        let outgoing_failed = lookup_invoice_response(
            &make_payment(PaymentDirection::Outbound, PaymentStatus::Failed),
            &hash,
            None,
        );
        assert_eq!(
            outgoing_failed.transaction_type,
            Some(TransactionType::Outgoing)
        );
        assert_eq!(outgoing_failed.state, Some(TransactionState::Failed));
        assert_eq!(outgoing_failed.settled_at, None);
        let serialized = serde_json::to_value(&outgoing_failed).unwrap();
        assert_eq!(serialized["type"], "outgoing");
        assert_eq!(serialized["state"], "failed");
    }
}
