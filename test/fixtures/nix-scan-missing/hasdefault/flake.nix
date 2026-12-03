{
  # Has packages.x86_64-linux.default. No inputs, so evaluating it needs no network.
  outputs = _: {
    packages.x86_64-linux.default = builtins.derivation {
      name = "fixture";
      system = "x86_64-linux";
      builder = "/bin/sh";
    };
  };
}
