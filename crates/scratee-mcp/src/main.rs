//! `scratee-mcp` binary: serves the SCRATEE MCP tools over `stdio`.
//!
//! `stdout` is reserved for JSON-RPC frames. Fatal startup diagnostics go to
//! `stderr` and never include document text, paths or terms.

use std::process::ExitCode;
use std::time::Duration;

use rmcp::ServiceExt;
use scratee_mcp::ScrateeMcp;

fn main() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("scratee-mcp: failed to start the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let code = runtime.block_on(run());
    // A pending read on stdin cannot be cancelled, so do not wait on it
    // forever after a shutdown signal.
    runtime.shutdown_timeout(Duration::from_secs(1));
    code
}

async fn run() -> ExitCode {
    let server = match ScrateeMcp::new() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("scratee-mcp: failed to load the extraction profile: {e}");
            return ExitCode::FAILURE;
        }
    };
    let service = match server.serve(rmcp::transport::stdio_pipes()).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("scratee-mcp: MCP initialization failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let token = service.cancellation_token();
    tokio::spawn(async move {
        shutdown_signal().await;
        token.cancel();
    });

    match service.waiting().await {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("scratee-mcp: server task failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Resolves on Ctrl+C, or SIGTERM on Unix.
async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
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
