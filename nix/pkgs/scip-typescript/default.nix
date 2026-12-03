# scip-typescript, the SCIP indexer for TypeScript and JavaScript (not in nixpkgs).
# Built from the upstream published release tarball (the npm registry artifact, with its
# compiled dist/ already in it), so there is no build step. The upstream repo locks with
# yarn and the tarball ships no lockfile, so package-lock.json here is generated from the
# tarball's package.json (devDependencies removed: the tarball is prebuilt) with
#   npm install --package-lock-only --ignore-scripts
# and committed. The dependency cache is a fixed-output derivation, so the build itself is
# offline.
{ lib, buildNpmPackage, fetchurl, jq, nodejs_22 }:
buildNpmPackage rec {
  pname = "scip-typescript";
  version = "0.6.2";
  nodejs = nodejs_22;

  src = fetchurl {
    url = "https://registry.npmjs.org/@sourcegraph/scip-typescript/-/scip-typescript-${version}.tgz";
    hash = "sha256-hfIcsHaXcFB2SL6ENdjr17MEanERccSoHysOgwczTCQ=";
  };
  sourceRoot = "package";

  # postPatch also runs in the dependency-cache derivation, which has no jq on PATH.
  # `scripts` goes too: the tarball's `prepare` runs yarn, and npm install runs it.
  # `bin` is a bare string in the tarball, which npm links as bin/@sourcegraph/scip-typescript
  # for a scoped package: name it.
  postPatch = ''
    ${jq}/bin/jq 'del(.devDependencies, .scripts) | .bin = {"scip-typescript": "dist/src/main.js"}' package.json > package.json.new && mv package.json.new package.json
    cp ${./package-lock.json} package-lock.json
  '';
  npmDepsHash = "sha256-IlLE3YUCyhHSV2Rz2frdp5tSPg+A3vsKcRWaMnIHlfw=";
  npmFlags = [ "--ignore-scripts" ];
  dontNpmBuild = true;

  meta = {
    description = "SCIP indexer for TypeScript and JavaScript";
    homepage = "https://github.com/sourcegraph/scip-typescript";
    license = lib.licenses.asl20;
    mainProgram = "scip-typescript";
  };
}
