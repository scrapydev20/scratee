//! `scratee-api` server binary. Listens on `0.0.0.0:${PORT:-3000}` and shuts
//! down gracefully on Ctrl+C or SIGTERM.

use std::error::Error;
use std::net::SocketAddr;
use std::process::ExitCode;
const DEFAULT_PORT: u16 = 3000;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    // Compile the profiles and matchers once; every request shares them.
    let state = scratee_api::AppState::new()?;

    let addr = SocketAddr::from(([0, 0, 0, 0], port()?));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    eprintln!("scratee-api {} listening on {addr}", scratee_api::VERSION);

    axum::serve(listener, scratee_api::app(state))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    eprintln!("scratee-api stopped");
    Ok(())
}

/// `$PORT`, or 3000 when unset or empty (shell `${PORT:-3000}` semantics).
fn port() -> Result<u16, Box<dyn Error>> {
    match std::env::var("PORT") {
        Ok(p) if !p.trim().is_empty() => p
            .trim()
            .parse()
            .map_err(|e| format!("invalid PORT {p:?}: {e}").into()),
        _ => Ok(DEFAULT_PORT),
    }
}

/// Resolves on Ctrl+C, or SIGTERM on Unix (e.g. `docker stop`).
async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            // No Ctrl+C handler available: wait for the other signal only.
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}
