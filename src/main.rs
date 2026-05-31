#![allow(clippy::too_many_arguments)]

use crate::config::Config;
use crate::payments::PaymentTracker;
use anyhow::anyhow;
use bitcoin::hashes::hex::FromHex;
use bitcoin::hashes::Hash;
use clap::Parser;
use ldk_server_client::client::LdkServerClient;
use ldk_server_client::ldk_server_grpc::api::{
    Bolt11ReceiveRequest, Bolt11SendRequest, GetBalancesRequest, GetNodeInfoRequest,
    GetPaymentDetailsRequest, ListPaymentsRequest, SpontaneousSendRequest,
};
use ldk_server_client::ldk_server_grpc::types::bolt11_invoice_description;
use ldk_server_client::ldk_server_grpc::types::payment_kind;
use ldk_server_client::ldk_server_grpc::types::{
    Bolt11InvoiceDescription as LdkBolt11InvoiceDescription, Network as LdkNetwork, Payment,
    PaymentStatus, RouteParametersConfig,
};
use ldk_server_client::{
    DEFAULT_MAX_CHANNEL_SATURATION_POWER_OF_HALF, DEFAULT_MAX_PATH_COUNT,
    DEFAULT_MAX_TOTAL_CLTV_EXPIRY_DELTA,
};
use lightning_invoice::{Bolt11Invoice, Bolt11InvoiceDescriptionRef};
use log::{debug, error, info};
use nostr::nips::nip04;
use nostr::nips::nip47::*;
use nostr::{
    Event, EventBuilder, EventId, Filter, JsonUtil, Keys, Kind, SecretKey, Tag, Timestamp,
};
use nostr_sdk::{Client, RelayPoolNotification};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{create_dir_all, read, File, OpenOptions};
use std::io::{BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{oneshot, Mutex, RwLock};
use tokio::{select, spawn};

mod config;
mod payments;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    pretty_env_logger::try_init()?;
    let config: Config = Config::parse();
    let keys = get_keys(&config.keys_file);

    let cert = read(config.tls_cert_file())?;
    let ldk_client = LdkServerClient::new(config.ldk_server_url.clone(), config.api_key(), &cert)
        .map_err(|e| anyhow!("failed to create LDK Server client: {e}"))?;

    if !config.recv_only() {
        let node_info = ldk_client
            .get_node_info(GetNodeInfoRequest {})
            .await
            .map_err(|e| anyhow!("failed to get LDK Server node info: {e}"))?;

        info!("Connected to LDK Server: {}", node_info.node_id);
    } else {
        info!("Connected to LDK Server")
    }

    let uri = NostrWalletConnectURI::new(
        keys.server_keys().public_key(),
        vec![config.relay.parse()?],
        keys.user_key.clone(),
        None,
    );
    info!("\n{uri}\n");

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
    mut keys: Nip47Keys,
    ldk_client: LdkServerClient,
    active_requests: Arc<RwLock<HashSet<EventId>>>,
) -> anyhow::Result<()> {
    let tracker = Arc::new(Mutex::new(PaymentTracker::new()));
    // loop in case we get disconnected
    loop {
        let client = Client::new(keys.server_keys());
        client.add_relay(config.relay.as_str()).await?;

        client.connect().await;

        // broadcast info event
        let content: String = methods(config)
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        if keys.sent_info_content.as_deref() != Some(content.as_str()) {
            let info = EventBuilder::new(Kind::WalletConnectInfo, content)
                .sign_with_keys(&keys.server_keys())?;
            client.send_event(&info).await?;

            keys.sent_info_content = Some(info.content);
            write_keys(keys.clone(), Path::new(&config.keys_file));
        }

        let subscription = Filter::new()
            .kinds(vec![Kind::WalletConnectRequest])
            .author(keys.user_keys().public_key())
            .pubkey(keys.server_keys().public_key())
            .since(Timestamp::now());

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
                                        Duration::from_secs(60),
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
    let decrypted = nip04::decrypt(
        &keys.server_key,
        &keys.user_keys().public_key(),
        &event.content,
    )?;
    let req: Request = Request::from_json(&decrypted)?;

    debug!("Request params: {:?}", req.params);

    // split up the multis into their parts
    match req.params {
        RequestParams::MultiPayInvoice(params) => {
            for inv in params.invoices {
                let params = RequestParams::PayInvoice(inv);
                let ldk = ldk.clone();
                let tracker = tracker.clone();
                let keys = keys.clone();
                let config = config.clone();
                let client = client.clone();
                let event = event.clone();
                spawn(async move {
                    handle_nwc_params(
                        params, req.method, &event, &keys, &config, &client, tracker, ldk,
                    )
                    .await
                })
                .await??;
            }

            Ok(())
        }
        RequestParams::MultiPayKeysend(params) => {
            for inv in params.keysends {
                let params = RequestParams::PayKeysend(inv);
                let ldk = ldk.clone();
                let tracker = tracker.clone();
                let keys = keys.clone();
                let config = config.clone();
                let client = client.clone();
                let event = event.clone();
                spawn(async move {
                    handle_nwc_params(
                        params, req.method, &event, &keys, &config, &client, tracker, ldk,
                    )
                    .await
                })
                .await??;
            }

            Ok(())
        }
        params => {
            handle_nwc_params(
                params, req.method, &event, &keys, &config, client, tracker, ldk,
            )
            .await
        }
    }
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
) -> anyhow::Result<()> {
    let mut d_tag: Option<Tag> = None;

    let content = if !check_nwc_permissions(config, method) {
        Response {
            result_type: method,
            error: Some(NIP47Error {
                code: ErrorCode::Restricted,
                message: "Method not allowed.".to_string(),
            }),
            result: None,
        }
    } else {
        match params {
            RequestParams::PayInvoice(params) => {
                d_tag = params.id.map(Tag::identifier);

                let invoice = Bolt11Invoice::from_str(&params.invoice)
                    .map_err(|_| anyhow!("Failed to parse invoice"))?;
                let msats = invoice
                    .amount_milli_satoshis()
                    .or(params.amount)
                    .unwrap_or(0);

                // Atomically check limits and reserve the amount
                let error_msg = {
                    let mut tracker_guard = tracker.lock().await;
                    if config.max_amount > 0 && msats > config.max_amount * 1_000 {
                        Some("Invoice amount too high.")
                    } else if config.daily_limit > 0
                        && tracker_guard.sum_payments() + msats > config.daily_limit * 1_000
                    {
                        Some("Daily limit exceeded.")
                    } else {
                        tracker_guard.add_payment(msats);
                        None
                    }
                };

                // verify amount, convert to msats
                match error_msg {
                    None => match pay_invoice(invoice, params.amount, ldk, method).await {
                        Ok(content) => {
                            if content.error.is_some() {
                                tracker.lock().await.remove_payment(msats);
                            }
                            content
                        }
                        Err(e) => {
                            error!("Error paying invoice: {e}");
                            tracker.lock().await.remove_payment(msats);

                            Response {
                                result_type: method,
                                error: Some(NIP47Error {
                                    code: ErrorCode::InsufficientBalance,
                                    message: format!("Failed to pay invoice: {e}"),
                                }),
                                result: None,
                            }
                        }
                    },
                    Some(err_msg) => Response {
                        result_type: method,
                        error: Some(NIP47Error {
                            code: ErrorCode::QuotaExceeded,
                            message: err_msg.to_string(),
                        }),
                        result: None,
                    },
                }
            }
            RequestParams::PayKeysend(params) => {
                d_tag = params.id.map(Tag::identifier);

                let msats = params.amount;
                // Atomically check limits and reserve the amount
                let error_msg = {
                    let mut tracker_guard = tracker.lock().await;
                    if config.max_amount > 0 && msats > config.max_amount * 1_000 {
                        Some("Invoice amount too high.")
                    } else if config.daily_limit > 0
                        && tracker_guard.sum_payments() + msats > config.daily_limit * 1_000
                    {
                        Some("Daily limit exceeded.")
                    } else {
                        tracker_guard.add_payment(msats);
                        None
                    }
                };

                // verify amount, convert to msats
                match error_msg {
                    None => {
                        let pubkey = bitcoin::secp256k1::PublicKey::from_str(&params.pubkey)?;
                        match pay_keysend(
                            pubkey,
                            params.preimage,
                            params.tlv_records,
                            msats,
                            ldk,
                            method,
                        )
                        .await
                        {
                            Ok(content) => {
                                if content.error.is_some() {
                                    tracker.lock().await.remove_payment(msats);
                                }
                                content
                            }
                            Err(e) => {
                                error!("Error paying keysend: {e}");
                                tracker.lock().await.remove_payment(msats);

                                Response {
                                    result_type: method,
                                    error: Some(NIP47Error {
                                        code: ErrorCode::PaymentFailed,
                                        message: format!("Failed to pay keysend: {e}"),
                                    }),
                                    result: None,
                                }
                            }
                        }
                    }
                    Some(err_msg) => Response {
                        result_type: method,
                        error: Some(NIP47Error {
                            code: ErrorCode::QuotaExceeded,
                            message: err_msg.to_string(),
                        }),
                        result: None,
                    },
                }
            }
            RequestParams::MakeInvoice(params) => {
                let description =
                    ldk_invoice_description(params.description, params.description_hash)?;
                let res = ldk
                    .bolt11_receive(Bolt11ReceiveRequest {
                        amount_msat: Some(params.amount),
                        description,
                        expiry_secs: params.expiry.unwrap_or(86_400) as u32,
                    })
                    .await?;

                info!("Created invoice: {}", res.invoice);

                Response {
                    result_type: method,
                    error: None,
                    result: Some(ResponseResult::MakeInvoice(MakeInvoiceResponse {
                        invoice: res.invoice,
                        payment_hash: Some(res.payment_hash),
                        description: None,
                        description_hash: None,
                        preimage: None,
                        amount: Some(params.amount),
                        created_at: None,
                        expires_at: None,
                    })),
                }
            }
            RequestParams::LookupInvoice(params) => {
                let mut invoice: Option<Bolt11Invoice> = None;
                let payment_hash: Vec<u8> = match params.payment_hash {
                    None => match params.invoice {
                        None => return Err(anyhow!("Missing payment_hash or invoice")),
                        Some(bolt11) => {
                            let inv = Bolt11Invoice::from_str(&bolt11)
                                .map_err(|_| anyhow!("Failed to parse invoice"))?;
                            invoice = Some(inv.clone());
                            inv.payment_hash().as_byte_array().to_vec()
                        }
                    },
                    Some(str) => FromHex::from_hex(&str)?,
                };

                match find_payment_by_hash(&ldk, &hex::encode(&payment_hash)).await? {
                    None => Response {
                        result_type: method,
                        error: Some(NIP47Error {
                            code: ErrorCode::NotFound,
                            message: "Invoice not found.".to_string(),
                        }),
                        result: None,
                    },
                    Some(res) => {
                        info!("Looked up payment: {}", res.id);

                        let (description, description_hash) = match invoice {
                            Some(ref inv) => match inv.description() {
                                Bolt11InvoiceDescriptionRef::Direct(desc) => {
                                    (Some(desc.to_string()), None)
                                }
                                Bolt11InvoiceDescriptionRef::Hash(hash) => {
                                    (None, Some(hash.0.to_string()))
                                }
                            },
                            None => (None, None),
                        };

                        let preimage = payment_preimage(&res);

                        let settled_at = if payment_status(&res) == Some(PaymentStatus::Succeeded) {
                            Some(res.latest_update_timestamp)
                        } else {
                            None
                        };

                        let expires_at = invoice.as_ref().map(|inv| {
                            Timestamp::from_secs(
                                inv.duration_since_epoch().as_secs() + inv.expiry_time().as_secs(),
                            )
                        });

                        Response {
                            result_type: method,
                            error: None,
                            result: Some(ResponseResult::LookupInvoice(LookupInvoiceResponse {
                                transaction_type: None,
                                state: None,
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
                            })),
                        }
                    }
                }
            }
            RequestParams::GetBalance => {
                let balance: u64 = if config.recv_only() || config.daily_limit == 0 {
                    let balances = ldk.get_balances(GetBalancesRequest {}).await?;
                    balances.total_lightning_balance_sats * 1_000
                } else {
                    // calculate remaining balance based on daily limit
                    let tracker = tracker.lock().await.sum_payments();
                    (config.daily_limit * 1_000).saturating_sub(tracker)
                };

                info!("Current balance: {balance} msats");

                Response {
                    result_type: method,
                    error: None,
                    result: Some(ResponseResult::GetBalance(GetBalanceResponse { balance })),
                }
            }
            RequestParams::GetInfo => {
                let node_info = ldk.get_node_info(GetNodeInfoRequest {}).await?;
                let best_block = node_info.current_best_block.clone();
                info!("Getting info");
                Response {
                    result_type: method,
                    error: None,
                    result: Some(ResponseResult::GetInfo(GetInfoResponse {
                        alias: node_info.node_alias,
                        color: None,
                        pubkey: Some(node_info.node_id),
                        network: Some(ldk_network_name(node_info.network)),
                        block_height: best_block.as_ref().map(|block| block.height),
                        block_hash: best_block.map(|block| block.block_hash),
                        methods: methods(config),
                        notifications: Vec::new(),
                    })),
                }
            }
            _ => {
                return Err(anyhow!("Command not supported"));
            }
        }
    };

    let encrypted = nip04::encrypt(
        &keys.server_key,
        &keys.user_keys().public_key(),
        content.as_json(),
    )?;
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
    ln_invoice: Bolt11Invoice,
    amount_msat: Option<u64>,
    ldk: LdkServerClient,
    method: Method,
) -> anyhow::Result<Response> {
    debug!("paying invoice: {ln_invoice}");

    let res = ldk
        .bolt11_send(Bolt11SendRequest {
            invoice: ln_invoice.to_string(),
            amount_msat,
            route_parameters: Some(default_route_parameters()),
        })
        .await?;

    let payment = wait_for_payment(&ldk, res.payment_id).await?;

    let response = match payment_status(&payment) {
        Some(PaymentStatus::Succeeded) => {
            info!("paid invoice: {}", ln_invoice.payment_hash());

            let preimage = payment_preimage(&payment)
                .ok_or_else(|| anyhow!("payment succeeded but no preimage was returned"))?;
            Response {
                result_type: method,
                error: None,
                result: Some(ResponseResult::PayInvoice(PayInvoiceResponse {
                    preimage,
                    fees_paid: payment.fee_paid_msat,
                })),
            }
        }
        Some(PaymentStatus::Failed) => Response {
            result_type: method,
            error: Some(NIP47Error {
                code: ErrorCode::PaymentFailed,
                message: "Payment failed".to_string(),
            }),
            result: None,
        },
        _ => Response {
            result_type: method,
            error: Some(NIP47Error {
                code: ErrorCode::PaymentFailed,
                message: "Payment status remained pending".to_string(),
            }),
            result: None,
        },
    };

    Ok(response)
}

async fn pay_keysend(
    pubkey: bitcoin::secp256k1::PublicKey,
    preimage: Option<String>,
    tlv_records: Vec<KeysendTLVRecord>,
    amount_msats: u64,
    ldk: LdkServerClient,
    method: Method,
) -> anyhow::Result<Response> {
    debug!("paying keysend to {pubkey} for {amount_msats}msats");

    if preimage.is_some() || !tlv_records.is_empty() {
        return Ok(Response {
            result_type: method,
            error: Some(NIP47Error {
                code: ErrorCode::NotImplemented,
                message: "LDK Server spontaneous payments do not support caller-provided preimages or custom TLV records".to_string(),
            }),
            result: None,
        });
    }

    let res = ldk
        .spontaneous_send(SpontaneousSendRequest {
            amount_msat: amount_msats,
            node_id: pubkey.to_string(),
            route_parameters: Some(default_route_parameters()),
        })
        .await?;

    let payment = wait_for_payment(&ldk, res.payment_id).await?;

    let response = match payment_status(&payment) {
        Some(PaymentStatus::Succeeded) => {
            info!("paid keysend to {pubkey} for {amount_msats}msats");

            let preimage = payment_preimage(&payment)
                .ok_or_else(|| anyhow!("payment succeeded but no preimage was returned"))?;
            Response {
                result_type: method,
                error: None,
                result: Some(ResponseResult::PayKeysend(PayKeysendResponse {
                    preimage,
                    fees_paid: payment.fee_paid_msat,
                })),
            }
        }
        Some(PaymentStatus::Failed) => Response {
            result_type: method,
            error: Some(NIP47Error {
                code: ErrorCode::PaymentFailed,
                message: "Payment failed".to_string(),
            }),
            result: None,
        },
        _ => Response {
            result_type: method,
            error: Some(NIP47Error {
                code: ErrorCode::PaymentFailed,
                message: "Payment status remained pending".to_string(),
            }),
            result: None,
        },
    };

    Ok(response)
}

fn default_route_parameters() -> RouteParametersConfig {
    RouteParametersConfig {
        max_total_routing_fee_msat: None,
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

async fn wait_for_payment(ldk: &LdkServerClient, payment_id: String) -> anyhow::Result<Payment> {
    let mut last_payment = None;
    for _ in 0..60 {
        let res = ldk
            .get_payment_details(GetPaymentDetailsRequest {
                payment_id: payment_id.clone(),
            })
            .await?;
        if let Some(payment) = res.payment {
            if payment_status(&payment) != Some(PaymentStatus::Pending) {
                return Ok(payment);
            }
            last_payment = Some(payment);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    last_payment.ok_or_else(|| anyhow!("payment {payment_id} was not found"))
}

async fn find_payment_by_hash(
    ldk: &LdkServerClient,
    payment_hash: &str,
) -> anyhow::Result<Option<Payment>> {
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
        Some(payment_kind::Kind::Bolt11Jit(bolt11)) => bolt11.hash == payment_hash,
        Some(payment_kind::Kind::Spontaneous(spontaneous)) => spontaneous.hash == payment_hash,
        _ => false,
    }
}

fn payment_preimage(payment: &Payment) -> Option<String> {
    match payment.kind.as_ref().and_then(|kind| kind.kind.as_ref()) {
        Some(payment_kind::Kind::Bolt11(bolt11)) => bolt11.preimage.clone(),
        Some(payment_kind::Kind::Bolt11Jit(bolt11)) => bolt11.preimage.clone(),
        Some(payment_kind::Kind::Bolt12Offer(bolt12)) => bolt12.preimage.clone(),
        Some(payment_kind::Kind::Bolt12Refund(bolt12)) => bolt12.preimage.clone(),
        Some(payment_kind::Kind::Spontaneous(spontaneous)) => spontaneous.preimage.clone(),
        _ => None,
    }
}

fn payment_status(payment: &Payment) -> Option<PaymentStatus> {
    PaymentStatus::from_i32(payment.status)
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
    #[serde(default)]
    sent_info_content: Option<String>,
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
            sent_info_content: None,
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
            let reader = BufReader::new(file);
            serde_json::from_reader(reader).expect("Could not parse JSON")
        }
        Err(_) => {
            let keys = Nip47Keys::generate();
            write_keys(keys, path)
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

fn check_nwc_permissions(config: &Config, method: Method) -> bool {
    methods(config).contains(&method)
}
