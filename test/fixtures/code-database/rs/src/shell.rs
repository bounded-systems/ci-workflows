use std::process::Command;

pub fn run(arg: &str) -> String {
    let out = Command::new("sh").arg("-c").arg(format!("echo {arg}")).output();
    match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
        Err(e) => e.to_string(),
    }
}
