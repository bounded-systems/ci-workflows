{
  # Tiny flake for self-test of .github/workflows/nix-scan.yml. It is only evaluated (never
  # built); its build-time closure is `hello`'s. nixpkgs is pinned by commit, and flake.lock
  # is committed, so the closure the lane scans never changes under it.
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/c555305170f8bdcc9d420912c04cdf3d6d61d08c";
  outputs = { nixpkgs, ... }: {
    packages.x86_64-linux.default = nixpkgs.legacyPackages.x86_64-linux.hello;
  };
}
