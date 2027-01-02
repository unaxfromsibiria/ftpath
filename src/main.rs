mod backend;
mod client;
mod crypto;
mod fake_names;
mod ftp_client;
mod index;
mod listing;
mod paths;
mod server;
mod server_state;
mod settings;
mod stat;
mod tcp;
mod udp;
mod utils;

use log::info;
use tokio::runtime::Builder;

async fn run(settings: &settings::Settings) -> Result<(), Box<dyn std::error::Error>> {
    if settings.is_server {
        server::run(settings.clone()).await;
    } else {
        // Client mode requires at least one service map.
        if let Err(err) = settings::validate(settings) {
            eprintln!("Configuration error: {}", err);
            std::process::exit(1);
        }
        client::run(settings.clone()).await;
    }
    Ok(())
}

fn main() {
    env_logger::init();
    let bin_name = std::env::args().next().map(
        |a| std::path::Path::new(&a).file_name().map(
            |f| f.to_string_lossy().into_owned()
        ).unwrap_or_else(|| a.clone())
    ).unwrap_or_else(|| "ftpath".to_string());

    let args: Vec<String> = std::env::args().skip(1).collect();

    let overrides = match settings::parse_cli_args(&args) {
        Ok(settings::CliParseResult::Help) => {
            utils::print_usage(&bin_name);
            return;
        }
        Ok(settings::CliParseResult::Args(o)) => o,
        Err(err) => {
            eprintln!("Error: {}", err);
            println!();
            utils::print_usage(&bin_name);
            std::process::exit(1);
        }
    };

    if let Some(key_size) = overrides.genkey {
        println!("{}", settings::generate_cipher_key(key_size));
        return;
    }

    if overrides.stat {
        match utils::show_stat_table(&settings::default_stat_filepath()) {
            Ok(()) => (),
            Err(err) => {
                eprintln!("Error: {}", err);
                std::process::exit(1);
            }
        }
        return;
    }

    if let Some(threshold) = overrides.health {
        // Default threshold: stat dump interval + 1s, so a fresh dump always passes.
        let dump_interval = settings::stat_show_interval_secs();
        let threshold = threshold.unwrap_or(dump_interval + 1);
        match utils::check_health(&settings::default_stat_filepath(), threshold, dump_interval) {
            Ok(msg) => println!("{}", msg),
            Err(msg) => {
                eprintln!("Health check failed: {}", msg);
                std::process::exit(1);
            }
        }
        return;
    }
    let settings = settings::create_settings(&overrides);
    utils::main_info(&settings);
    // Workers optional: 0/unset means tokio auto-detects CPU cores, otherwise the explicit count applies.
    let mut builder = Builder::new_multi_thread();
    builder.enable_all();
    if settings.workers > 0 {
        builder.worker_threads(settings.workers);
        info!("Tokio worker threads: {}", settings.workers);
    } else {
        info!("Tokio worker threads: default (auto-detected CPU cores)");
    }
    let rt = builder.build().expect("Failed to build Tokio runtime");
    let _ = rt.block_on(run(&settings));
}