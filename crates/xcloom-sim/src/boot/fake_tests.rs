use super::*;

type Responder = Box<dyn FnMut(&str, &[String]) -> CmdOutput>;

/// Recording [`CommandRunner`] that never spawns a process.
pub struct FakeRunner {
    pub calls: Vec<Vec<String>>,
    pub pauses: usize,
    pre_boot_instance: Option<SimBootInstanceInfo>,
    respond: Responder,
}

impl FakeRunner {
    pub fn new(respond: impl FnMut(&str, &[String]) -> CmdOutput + 'static) -> Self {
        Self {
            calls: Vec::new(),
            pauses: 0,
            pre_boot_instance: None,
            respond: Box::new(respond),
        }
    }

    pub fn with_pre_boot_instance(mut self, info: SimBootInstanceInfo) -> Self {
        self.pre_boot_instance = Some(info);
        self
    }

    pub fn ran(&self, needle: &[&str]) -> bool {
        self.calls.iter().any(|c| {
            c.windows(needle.len())
                .any(|w| w.iter().zip(needle).all(|(a, b)| a == b))
        })
    }
}

impl CommandRunner for FakeRunner {
    fn run(&mut self, program: &str, args: &[String]) -> Result<CmdOutput> {
        let mut call = vec![program.to_string()];
        call.extend(args.iter().cloned());
        self.calls.push(call);
        Ok((self.respond)(program, args))
    }

    fn pause(&mut self, _d: Duration) {
        self.pauses += 1;
    }

    fn sim_boot_instance_info(&mut self, _udid: &str) -> Option<SimBootInstanceInfo> {
        self.pre_boot_instance.clone()
    }
}

pub fn ok(stdout: &str) -> CmdOutput {
    CmdOutput {
        success: true,
        code: Some(0),
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
    }
}

/// `launchctl print-disabled system` output as an iOS 27.3 simulator prints it, with the
/// paired-watch daemons `launchd_sim` lists as enabled and `disabled` marked disabled.
pub fn print_disabled(disabled: &[&str]) -> CmdOutput {
    let mut out = String::from("\tdisabled services = {\n");
    for l in ["com.apple.companionmessagesd", "com.apple.pairedsyncd"] {
        out.push_str(&format!("\t\t\"{l}\" => enabled\n"));
    }
    for l in disabled {
        out.push_str(&format!("\t\t\"{l}\" => disabled\n"));
    }
    out.push_str("\t}\n");
    ok(&out)
}

pub fn fail(code: i32, stderr: &str) -> CmdOutput {
    CmdOutput {
        success: false,
        code: Some(code),
        stdout: Vec::new(),
        stderr: stderr.as_bytes().to_vec(),
    }
}

pub fn devices_json(devs: &[(&str, &str, &str)]) -> String {
    let items: Vec<String> = devs
        .iter()
        .map(|(udid, name, state)| {
            format!(
                r#"{{"udid":"{udid}","name":"{name}","state":"{state}","isAvailable":true,"deviceTypeIdentifier":"com.apple.CoreSimulator.SimDeviceType.iPhone-17"}}"#
            )
        })
        .collect();
    format!(
        r#"{{"devices":{{"com.apple.CoreSimulator.SimRuntime.iOS-26-0":[{}]}}}}"#,
        items.join(",")
    )
}
