use crate::shell;

pub struct Job {
    pub name: String,
}

impl Job {
    pub fn new(name: &str) -> Job {
        Job { name: name.to_string() }
    }
}

// The user-supplied name flows through here into shell::run.
pub fn run(name: &str) -> String {
    let job = Job::new(name);
    shell::run(&job.name)
}
