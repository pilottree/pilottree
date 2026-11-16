//! `pt`: see `pilottree_server::cli`.

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match pilottree_server::cli::run(&args).await {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("pt: {error}");
            std::process::exit(1);
        }
    }
}
