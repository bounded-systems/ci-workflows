{
  # Imports a module that does not parse: broken, not missing.
  outputs = _: { packages = import ./module.nix; };
}
