{
  # A dev shell and a differently named package, but no packages.x86_64-linux.default.
  outputs = _: {
    devShells.x86_64-linux.default = { };
    packages.x86_64-linux.other = builtins.derivation {
      name = "fixture";
      system = "x86_64-linux";
      builder = "/bin/sh";
    };
  };
}
