mod jobs;
mod shell;

fn main() {
    let name = std::env::args().nth(1).unwrap_or_default();
    println!("{}", jobs::run(&name));
}
