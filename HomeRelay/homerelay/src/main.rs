use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tokio::sync::watch;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use homerelay::config::{load_client_config, load_server_config};
use homerelay::crypto::generate_psk_hex;
use homerelay::led::LedController;
use homerelay::metrics::{run_status_server, Metrics};
use homerelay::session::{run_client, run_server};

#[derive(Parser)]
#[command(
    name = "homerelay",
    version,
    about = "Minimal personal reverse-tunnel SOCKS5 proxy for WS1608 and cloud hosts"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// 启动云端反向隧道服务端与回环 SOCKS5 入口
    Server {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// 启动家庭端 WS1608 反向隧道客户端
    Client {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// 使用操作系统 CSPRNG 生成 32 字节（64 位 hex）PSK
    GenPsk,
}

fn init_tracing(level: &str) {
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(level))
        .unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stdout)
        .try_init();
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("register SIGTERM");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => info!("收到 SIGINT，开始优雅退出"),
            _ = term.recv() => info!("收到 SIGTERM，开始优雅退出"),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        info!("收到中断信号，开始优雅退出");
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Command::GenPsk => match generate_psk_hex() {
            Ok(hex) => {
                println!("{hex}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("生成 PSK 失败: {e}");
                ExitCode::FAILURE
            }
        },
        Command::Server { config } => {
            let (cfg, psk, auth) = match load_server_config(&config) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("服务端配置错误: {e}");
                    return ExitCode::FAILURE;
                }
            };
            init_tracing(&cfg.log_level);

            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(cfg.worker_threads)
                .enable_all()
                .build()
            {
                Ok(r) => r,
                Err(e) => {
                    error!(error = %e, "构建 Tokio 运行时失败");
                    return ExitCode::FAILURE;
                }
            };

            let res = rt.block_on(async move {
                let metrics = Metrics::new();
                let (shutdown_tx, shutdown_rx) = watch::channel(false);

                let status_handle = cfg.status_listen.map(|addr| {
                    let m = metrics.clone();
                    let rx = shutdown_rx.clone();
                    tokio::spawn(async move {
                        if let Err(e) = run_status_server(addr, m, rx).await {
                            error!(error = %e, "status 端点异常退出");
                        }
                    })
                });

                let srv = run_server(cfg, psk, auth, metrics, shutdown_rx);
                tokio::pin!(srv);
                tokio::select! {
                    r = &mut srv => r,
                    _ = wait_shutdown_signal() => {
                        let _ = shutdown_tx.send(true);
                        srv.await
                    }
                }?;

                if let Some(h) = status_handle {
                    let _ = h.await;
                }
                Ok::<(), std::io::Error>(())
            });

            match res {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    error!(error = %e, "服务端异常退出");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Client { config } => {
            let (cfg, psk) = match load_client_config(&config) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("客户端配置错误: {e}");
                    return ExitCode::FAILURE;
                }
            };
            init_tracing(&cfg.log_level);

            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(cfg.worker_threads)
                .enable_all()
                .build()
            {
                Ok(r) => r,
                Err(e) => {
                    error!(error = %e, "构建 Tokio 运行时失败");
                    return ExitCode::FAILURE;
                }
            };

            let res = rt.block_on(async move {
                let metrics = Metrics::new();
                let led = LedController::new(&cfg.led_root, cfg.led_enabled);
                let (shutdown_tx, shutdown_rx) = watch::channel(false);

                let led_handle = {
                    let l = led.clone();
                    let rx = shutdown_rx.clone();
                    tokio::spawn(async move { l.run(rx).await })
                };

                let status_handle = cfg.status_listen.map(|addr| {
                    let m = metrics.clone();
                    let rx = shutdown_rx.clone();
                    tokio::spawn(async move {
                        if let Err(e) = run_status_server(addr, m, rx).await {
                            error!(error = %e, "status 端点异常退出");
                        }
                    })
                });

                let cli_fut = run_client(cfg, psk, metrics, led, shutdown_rx);
                tokio::pin!(cli_fut);
                tokio::select! {
                    r = &mut cli_fut => r,
                    _ = wait_shutdown_signal() => {
                        let _ = shutdown_tx.send(true);
                        cli_fut.await
                    }
                }?;

                let _ = led_handle.await;
                if let Some(h) = status_handle {
                    let _ = h.await;
                }
                Ok::<(), std::io::Error>(())
            });

            match res {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    error!(error = %e, "客户端异常退出");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
