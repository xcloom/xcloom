fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(xcloom_sim::lease::run_sim_lease_helper_argv(&args));
}
