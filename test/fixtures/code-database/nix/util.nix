{ lib }:
rec {
  greet = name: "hello, ${name}";
  upperAll = xs: map lib.toUpper xs;
}
