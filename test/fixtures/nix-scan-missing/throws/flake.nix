{
  # Declares the default package, but evaluating it throws: broken, not missing.
  outputs = _: { packages.x86_64-linux.default = throw "fixture evaluation failure"; };
}
