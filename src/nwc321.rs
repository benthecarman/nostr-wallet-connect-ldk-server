use bitcoin::Network;
use bitcoin_payment_instructions::amount::Amount;
use bitcoin_payment_instructions::hrn_resolution::DummyHrnResolver;
use bitcoin_payment_instructions::{
    FixedAmountPaymentInstructions, ParseError, PaymentInstructions, PaymentMethod,
};
use lightning_invoice::Bolt11Invoice;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;

pub const PAY_METHOD: &str = "pay";
pub const RECEIVE_METHOD: &str = "receive";
const BOLT12_PAYER_NOTE_LIMIT: usize = 512;

#[derive(Debug, Deserialize)]
#[serde(tag = "method", content = "params")]
#[serde(rename_all = "snake_case")]
pub enum Request {
    Pay(PayRequest),
    Receive(ReceiveRequest),
}

#[derive(Debug, Deserialize)]
pub struct PayRequest {
    pub payment: String,
    pub amount: Option<u64>,
    pub payer_note: Option<String>,
    /// Maximum routing fee, in msats
    pub max_fee: Option<u64>,
    #[allow(dead_code)]
    pub metadata: Option<Value>,
}

#[derive(Debug, Deserialize)]
pub struct ReceiveRequest {
    pub amount: Option<u64>,
    pub description: Option<String>,
    #[allow(dead_code)]
    pub metadata: Option<Value>,
}

#[derive(Debug)]
pub enum SelectedInstruction {
    Bolt11 {
        invoice: Bolt11Invoice,
        amount_msat: u64,
    },
    Bolt12 {
        offer: String,
        amount_msat: u64,
        payer_note: Option<String>,
    },
}

impl SelectedInstruction {
    pub fn amount_msat(&self) -> u64 {
        match self {
            Self::Bolt11 { amount_msat, .. } | Self::Bolt12 { amount_msat, .. } => *amount_msat,
        }
    }

    pub fn instruction_type(&self) -> &'static str {
        match self {
            Self::Bolt11 { .. } => "bolt11",
            Self::Bolt12 { .. } => "bolt12",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestErrorCode {
    BadRequest,
    UnsupportedPaymentInstruction,
    UnsupportedNetwork,
}

#[derive(Debug)]
pub struct RequestError {
    pub code: RequestErrorCode,
    pub message: String,
}

impl RequestError {
    fn new(code: RequestErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

pub async fn select_payment_instruction(
    request: PayRequest,
    network: Network,
) -> Result<SelectedInstruction, RequestError> {
    if request.payment.trim() != request.payment
        || !request
            .payment
            .split_once(':')
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("bitcoin"))
    {
        return Err(RequestError::new(
            RequestErrorCode::BadRequest,
            "payment must be a BIP-321 bitcoin: URI",
        ));
    }

    // This service ignores optional callbacks and rejects required callbacks.
    let payment = without_optional_pop(&request.payment);
    let instructions = PaymentInstructions::parse(
        &payment,
        network,
        &DummyHrnResolver,
        // This service cannot safely open local proof-of-payment callback URIs.
        false,
    )
    .await
    .map_err(map_parse_error)?;

    let fixed = resolve_amount(instructions, request.amount).await?;
    let amount_msat = fixed.ln_payment_amount().ok_or_else(|| {
        RequestError::new(
            RequestErrorCode::UnsupportedPaymentInstruction,
            "no supported Bitcoin-denominated Lightning instruction was found",
        )
    })?;
    let amount_msat = amount_msat.milli_sats();
    if amount_msat == 0 {
        return Err(RequestError::new(
            RequestErrorCode::BadRequest,
            "payment amount must be greater than zero",
        ));
    }

    let payer_note = request.payer_note.filter(|note| !note.is_empty());
    if payer_note
        .as_ref()
        .is_some_and(|note| note.len() > BOLT12_PAYER_NOTE_LIMIT)
    {
        return Err(RequestError::new(
            RequestErrorCode::BadRequest,
            "payer_note exceeds the BOLT12 512-byte limit",
        ));
    }

    // Prefer BOLT12, matching LDK's unified-payment preference and preserving payer notes.
    if let Some(offer) = fixed.methods().iter().find_map(|method| match method {
        PaymentMethod::LightningBolt12(offer) => Some(offer.to_string()),
        _ => None,
    }) {
        return Ok(SelectedInstruction::Bolt12 {
            offer,
            amount_msat,
            payer_note,
        });
    }

    if payer_note.is_some() {
        return Err(RequestError::new(
            RequestErrorCode::BadRequest,
            "payer_note requires a BOLT12 payment instruction",
        ));
    }

    if let Some(invoice) = fixed.methods().iter().find_map(|method| match method {
        PaymentMethod::LightningBolt11(invoice) => Some(invoice.clone()),
        _ => None,
    }) {
        return Ok(SelectedInstruction::Bolt11 {
            invoice,
            amount_msat,
        });
    }

    Err(RequestError::new(
        RequestErrorCode::UnsupportedPaymentInstruction,
        "no supported Lightning payment instruction was found",
    ))
}

fn without_optional_pop(payment: &str) -> Cow<'_, str> {
    let Some((prefix, query)) = payment.split_once('?') else {
        return Cow::Borrowed(payment);
    };
    let (query, fragment) = query
        .split_once('#')
        .map_or((query, None), |(query, fragment)| (query, Some(fragment)));

    let mut removed = false;
    let retained = query
        .split('&')
        .filter(|parameter| {
            let name = parameter
                .split_once('=')
                .map_or(*parameter, |(name, _)| name);
            let keep = !name.eq_ignore_ascii_case("pop");
            removed |= !keep;
            keep
        })
        .collect::<Vec<_>>();

    if !removed {
        return Cow::Borrowed(payment);
    }

    let mut normalized = prefix.to_string();
    if !retained.is_empty() {
        normalized.push('?');
        normalized.push_str(&retained.join("&"));
    }
    if let Some(fragment) = fragment {
        normalized.push('#');
        normalized.push_str(fragment);
    }
    Cow::Owned(normalized)
}

async fn resolve_amount(
    instructions: PaymentInstructions,
    requested_amount: Option<u64>,
) -> Result<FixedAmountPaymentInstructions, RequestError> {
    match instructions {
        PaymentInstructions::ConfigurableAmount(instructions) => {
            let requested_amount = requested_amount.ok_or_else(|| {
                RequestError::new(
                    RequestErrorCode::BadRequest,
                    "amount is required for a variable-amount payment instruction",
                )
            })?;
            if requested_amount == 0 {
                return Err(RequestError::new(
                    RequestErrorCode::BadRequest,
                    "amount must be greater than zero",
                ));
            }
            let amount = Amount::from_milli_sats(requested_amount).map_err(|_| {
                RequestError::new(RequestErrorCode::BadRequest, "amount is invalid")
            })?;
            instructions
                .set_amount(amount, &DummyHrnResolver)
                .await
                .map_err(|message| RequestError::new(RequestErrorCode::BadRequest, message))
        }
        PaymentInstructions::FixedAmount(instructions) => {
            if let Some(requested_amount) = requested_amount {
                let encoded_amount = instructions.ln_payment_amount().ok_or_else(|| {
                    RequestError::new(
                        RequestErrorCode::UnsupportedPaymentInstruction,
                        "the Lightning instruction is not denominated in Bitcoin",
                    )
                })?;
                if requested_amount != encoded_amount.milli_sats() {
                    return Err(RequestError::new(
                        RequestErrorCode::BadRequest,
                        "amount conflicts with the payment instruction",
                    ));
                }
            }
            Ok(instructions)
        }
    }
}

fn map_parse_error(error: ParseError) -> RequestError {
    match error {
        ParseError::WrongNetwork => RequestError::new(
            RequestErrorCode::UnsupportedNetwork,
            "the payment instruction is for a different Bitcoin network",
        ),
        ParseError::UnknownPaymentInstructions => RequestError::new(
            RequestErrorCode::UnsupportedPaymentInstruction,
            "no supported payment instruction was found",
        ),
        ParseError::UnknownRequiredParameter => RequestError::new(
            RequestErrorCode::BadRequest,
            "unknown or unsupported required BIP-321 parameter",
        ),
        ParseError::InstructionsExpired => RequestError::new(
            RequestErrorCode::BadRequest,
            "the payment instruction has expired",
        ),
        error => RequestError::new(
            RequestErrorCode::BadRequest,
            format!("invalid BIP-321 payment URI: {error:?}"),
        ),
    }
}

#[derive(Debug, Serialize)]
pub struct Response<T> {
    pub result_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ResponseError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<T>,
}

impl<T> Response<T> {
    pub fn success(result_type: impl Into<String>, result: T) -> Self {
        Self {
            result_type: result_type.into(),
            error: None,
            result: Some(result),
        }
    }

    pub fn error(
        result_type: impl Into<String>,
        code: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            result_type: result_type.into(),
            error: Some(ResponseError {
                code,
                message: message.into(),
            }),
            result: None,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ResponseError {
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct PayResponse {
    pub transaction_id: String,
    pub state: &'static str,
    pub instruction_type: &'static str,
    pub amount: u64,
    pub fees_paid: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preimage: Option<String>,
    pub created_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settled_at: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct ReceiveResponse {
    pub bip321: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction_id: Option<String>,
}

pub fn bip321_offer_uri(offer: &str) -> String {
    format!("bitcoin:?lno={offer}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::{sha256, Hash};
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
    use std::time::{SystemTime, UNIX_EPOCH};

    const SAMPLE_SIGNET_OFFER: &str = "lno1qgs0v8hw8d368q9yw7sx8tejk2aujlyll8cp7tzzyh5h8xyppqqqqqqgqvqcdgq2qenxzatrv46pvggrv64u366d5c0rr2xjc3fq6vw2hh6ce3f9p7z4v4ee0u7avfynjw9q";

    fn invoice(currency: Currency, amount_msat: u64) -> Bolt11Invoice {
        let secret_key = SecretKey::from_slice(&[42; 32]).unwrap();
        InvoiceBuilder::new(currency)
            .description("test invoice".to_string())
            .payment_hash(sha256::Hash::hash(&[1; 32]))
            .payment_secret(PaymentSecret([2; 32]))
            .amount_milli_satoshis(amount_msat)
            .duration_since_epoch(SystemTime::now().duration_since(UNIX_EPOCH).unwrap())
            .min_final_cltv_expiry_delta(144)
            .build_signed(|hash| Secp256k1::new().sign_ecdsa_recoverable(hash, &secret_key))
            .unwrap()
    }

    fn pay_request(payment: String, amount: Option<u64>) -> PayRequest {
        PayRequest {
            payment,
            amount,
            payer_note: None,
            max_fee: None,
            metadata: None,
        }
    }

    #[tokio::test]
    async fn selects_bolt12_from_bip321_uri() {
        let selected = select_payment_instruction(
            pay_request(bip321_offer_uri(SAMPLE_SIGNET_OFFER), Some(100_000)),
            Network::Signet,
        )
        .await
        .unwrap();

        assert!(matches!(
            selected,
            SelectedInstruction::Bolt12 {
                amount_msat: 100_000,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn selects_bolt11_from_bip321_uri() {
        let invoice = invoice(Currency::Bitcoin, 1_000_000);
        let selected = select_payment_instruction(
            pay_request(format!("bitcoin:?lightning={invoice}"), Some(1_000_000)),
            Network::Bitcoin,
        )
        .await
        .unwrap();

        assert!(matches!(
            selected,
            SelectedInstruction::Bolt11 {
                amount_msat: 1_000_000,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn rejects_wrong_network() {
        let error = select_payment_instruction(
            pay_request(bip321_offer_uri(SAMPLE_SIGNET_OFFER), Some(100_000)),
            Network::Bitcoin,
        )
        .await
        .unwrap_err();

        assert_eq!(error.code, RequestErrorCode::UnsupportedNetwork);
    }

    #[tokio::test]
    async fn rejects_required_pop_callback() {
        let payment = format!(
            "{}&req-pop=myapp%3Aproof",
            bip321_offer_uri(SAMPLE_SIGNET_OFFER)
        );
        let error =
            select_payment_instruction(pay_request(payment, Some(100_000)), Network::Signet)
                .await
                .unwrap_err();

        assert_eq!(error.code, RequestErrorCode::BadRequest);
    }

    #[tokio::test]
    async fn ignores_optional_pop_callback() {
        let payment = format!("bitcoin:?PoP=myapp%3Aproof&lno={SAMPLE_SIGNET_OFFER}");
        let selected =
            select_payment_instruction(pay_request(payment, Some(100_000)), Network::Signet)
                .await
                .unwrap();

        assert!(matches!(selected, SelectedInstruction::Bolt12 { .. }));
    }

    #[tokio::test]
    async fn rejects_zero_amount() {
        let error = select_payment_instruction(
            pay_request(bip321_offer_uri(SAMPLE_SIGNET_OFFER), Some(0)),
            Network::Signet,
        )
        .await
        .unwrap_err();

        assert_eq!(error.code, RequestErrorCode::BadRequest);
    }

    #[tokio::test]
    async fn rejects_payer_note_that_ldk_would_truncate() {
        let mut request = pay_request(bip321_offer_uri(SAMPLE_SIGNET_OFFER), Some(100_000));
        request.payer_note = Some("a".repeat(BOLT12_PAYER_NOTE_LIMIT + 1));

        let error = select_payment_instruction(request, Network::Signet)
            .await
            .unwrap_err();

        assert_eq!(error.code, RequestErrorCode::BadRequest);
    }

    #[tokio::test]
    async fn rejects_payer_note_for_bolt11() {
        let invoice = invoice(Currency::Bitcoin, 1_000_000);
        let mut request = pay_request(format!("bitcoin:?lightning={invoice}"), Some(1_000_000));
        request.payer_note = Some("payer note".to_string());

        let error = select_payment_instruction(request, Network::Bitcoin)
            .await
            .unwrap_err();

        assert_eq!(error.code, RequestErrorCode::BadRequest);
    }

    #[test]
    fn formats_bip321_offer() {
        assert_eq!(bip321_offer_uri("lno1example"), "bitcoin:?lno=lno1example");
    }
}
