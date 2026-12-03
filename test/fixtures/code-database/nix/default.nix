{ pkgs ? import <nixpkgs> { } }:
let
  util = import ./util.nix { inherit (pkgs) lib; };
in
{
  greeting = util.greet "world";
  names = util.upperAll [ "a" "b" ];
}
