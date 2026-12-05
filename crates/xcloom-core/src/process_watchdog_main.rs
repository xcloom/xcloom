fn main() {
    #[cfg(unix)]
    {
        let args: Vec<String> = std::env::args().skip(1).collect();
        std::process::exit(xcloom_core::process_guard::run_process_watchdog_cli(&args));
    }
    #[cfg(not(unix))]
    {
        eprintln!("xcloom-process-watchdog requires Unix");
        std::process::exit(2);
    }
}
