# scip-python, the SCIP indexer for Python (not in nixpkgs; a Pyright fork). Built from the
# upstream published release tarball (the npm registry artifact: a webpack bundle in
# dist/ plus its runtime dependencies), so there is no build step. package-lock.json is
# generated from the tarball's package.json (devDependencies removed) with
#   npm install --package-lock-only --ignore-scripts
# and committed; the dependency cache is a fixed-output derivation, so the build itself
# is offline. At run time it needs `python3` (and its pip) on PATH: the caller supplies
# that, it is not wrapped in here.
{ lib, buildNpmPackage, fetchurl, jq, nodejs_22 }:
buildNpmPackage rec {
  pname = "scip-python";
  version = "0.6.8";
  nodejs = nodejs_22;

  src = fetchurl {
    url = "https://registry.npmjs.org/@sourcegraph/scip-python/-/scip-python-${version}.tgz";
    hash = "sha256-L79CT3XYO8woFdN+P7pVJyoUVvlXxgo/2+qpP8sBVlM=";
  };
  sourceRoot = "package";

  # postPatch also runs in the dependency-cache derivation, which has no jq on PATH
  postPatch = ''
    ${jq}/bin/jq 'del(.devDependencies)' package.json > package.json.new && mv package.json.new package.json
    cp ${./package-lock.json} package-lock.json
  '';
  npmDepsHash = "sha256-iacM9OhulRPfqd9uauxewtkwFHA0NhCK3/VkTXGhiQ4=";
  npmFlags = [ "--ignore-scripts" ];
  dontNpmBuild = true;

  meta = {
    description = "SCIP indexer for Python";
    homepage = "https://github.com/sourcegraph/scip-python";
    license = lib.licenses.mit;
    mainProgram = "scip-python";
  };
}
