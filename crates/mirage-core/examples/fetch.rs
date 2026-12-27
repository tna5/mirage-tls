//! cargo run -p mirage-core --example fetch -- <profile> <url> [off|auto|force]
use mirage_core::{Client, ClientOptions, Http3Mode, Profile};

#[tokio::main]
async fn main() -> mirage_core::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let profile = args.get(1).map(String::as_str).unwrap_or("chrome");
    let url = args.get(2).map(String::as_str).unwrap_or("https://tls.peet.ws/api/all");
    let mut opts = ClientOptions::new(Profile::get(profile)?);
    if let Some(mode) = args.get(3) {
        opts.http3 = Http3Mode::parse(mode)?;
    }
    let client = Client::new(opts)?;
    let res = client.get(url).await?;
    eprintln!("{} {} ({})", res.version, res.status, res.url);
    println!("{}", res.text());
    Ok(())
}
