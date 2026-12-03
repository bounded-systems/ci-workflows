# The SCIP indexers for the all-symbol experiment (run_scip.py), as one environment, from
# the same packages nix/code-database.nix uses (nix/pkgs/scip-*, nixpkgs' rust-analyzer and
# scip CLI). cargo and rustc are NOT here: the Rust subject needs the toolchain its own
# rust-toolchain.toml pins, which the job installs with rustup.
{ pkgs }:
pkgs.buildEnv {
  name = "scip-experiment-tools";
  paths = [
    (pkgs.callPackage ../../nix/pkgs/scip-typescript { })
    (pkgs.callPackage ../../nix/pkgs/scip-python { })
    pkgs.scip
    pkgs.rust-analyzer
    pkgs.nodejs_22
    (pkgs.python3.withPackages (p: [ p.pip ]))
  ];
}
