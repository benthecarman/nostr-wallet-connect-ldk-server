use clap::Parser;

#[derive(Parser, Debug, Clone)]
#[command(version, author, about)]
/// A NIP 47 tool
pub struct Config {
    #[clap(default_value_t = String::from("keys.json"), long)]
    /// Location of keys file
    pub keys_file: String,
    #[clap(long)]
    /// Relay to use for communicating
    pub relay: String,
    /// Max invoice payment amount, in satoshis
    #[clap(default_value_t = 100_000, long)]
    pub max_amount: u64,
    /// Max payment amount per day, in satoshis
    #[clap(default_value_t = 100_000, long)]
    pub daily_limit: u64,
    /// Max routing fee per payment, in satoshis
    #[clap(default_value_t = 1_000, long)]
    pub max_fee: u64,
    #[clap(default_value_t = String::from("127.0.0.1:3536"), long)]
    /// Base URL of the LDK Server gRPC endpoint, without scheme
    pub ldk_server_url: String,
    #[clap(long)]
    /// Hex-encoded macaroon for LDK Server authentication
    pub macaroon: Option<String>,
    #[clap(long)]
    /// Path to file containing the hex-encoded LDK Server macaroon
    macaroon_file: Option<String>,
    #[clap(long)]
    /// Path to the LDK Server TLS certificate file
    tls_cert_file: Option<String>,
    #[clap(long)]
    /// Restrict advertised NWC methods to receive-only operations
    pub recv_only: bool,
}

impl Config {
    pub fn macaroon(&self) -> String {
        if let Some(macaroon) = self.macaroon.clone() {
            return macaroon;
        }

        let macaroon_file = self
            .macaroon_file
            .clone()
            .unwrap_or_else(default_macaroon_file);
        std::fs::read_to_string(&macaroon_file)
            .unwrap_or_else(|e| panic!("failed to read macaroon file {macaroon_file}: {e}"))
            .trim()
            .to_string()
    }

    pub fn tls_cert_file(&self) -> String {
        self.tls_cert_file
            .clone()
            .unwrap_or_else(default_tls_cert_file)
    }

    pub fn recv_only(&self) -> bool {
        self.recv_only
    }
}

fn home_directory() -> String {
    let buf = home::home_dir().expect("Failed to get home dir");
    let str = format!("{}", buf.display());

    match str.strip_suffix('/') {
        Some(stripped) => stripped.to_string(),
        None => str,
    }
}

pub fn default_tls_cert_file() -> String {
    format!("{}/.ldk-server/tls.crt", home_directory())
}

pub fn default_macaroon_file() -> String {
    format!(
        "{}/.ldk-server/bitcoin/macaroons/admin.macaroon",
        home_directory()
    )
}
