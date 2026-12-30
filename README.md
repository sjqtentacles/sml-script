# sml-script

[![CI](https://github.com/sjqtentacles/sml-script/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-script/actions/workflows/ci.yml)

Bitcoin Script stack machine interpreter (subset) in pure Standard ML

## Installation

```
smlpkg add github.com/sjqtentacles/sml-script
smlpkg sync
```

## Usage

```sml
(* Build a P2PKH locking script: OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIG.
   "83E10AF3" is what OP_HASH160 gives here for "mypubkey". *)
val lock = Script.p2pkh "83E10AF3"

(* Evaluate with an unlocking stack. The head of the list is the top of the
   stack, so the public key comes before the signature. *)
val result = Script.eval lock ["mypubkey", "mysig"]
(* => SOME ["1"]; NONE if the key does not match the hash *)

(* Inline script construction *)
val script : Script.script =
  [ Script.OP_PUSH "hello"
  , Script.OP_DUP
  , Script.OP_EQUAL
  ]

(* Serialise / deserialise *)
val s   = Script.serialize script     (* "PUSH:hello DUP EQUAL" *)
val s'  = Script.deserialize s        (* SOME [...] *)
```

## Not real cryptography

This is a model of the stack machine, not a script verifier:

- `OP_CHECKSIG` and `OP_CHECKMULTISIG` are stubs. They take their operands off
  the stack and always push `"1"`; no signature is checked.
- `OP_HASH160` is a 32-bit rolling hash written as 1 to 8 hex digits, not
  RIPEMD-160 of SHA-256.

## Example

`make example` builds and runs [`examples/demo.sml`](examples/demo.sml), which
evaluates a few scripts on the stack machine (arithmetic, equality, an
`IF/ELSE` branch, and an aborting `OP_RETURN`) and round-trips a P2PKH template
through (de)serialization. The stack is printed top-first:

```
$ make example
Bitcoin Script (subset) stack machine:
  [PUSH 2, PUSH 3, ADD]       = SOME [5]
  [PUSH ab, PUSH ab, EQUAL]   = SOME [1]
  [PUSH 1, IF yes ELSE no]    = SOME [yes]
  [PUSH 0, IF yes ELSE no]    = SOME [no]
  [PUSH x, RETURN]            = NONE (script failed)

P2PKH template (pubkey hash = "deadbeef"):
  serialized   = DUP HASH160 PUSH:deadbeef EQUALVERIFY CHECKSIG
  round-trip ok = true
```

## Testing

```
make test       # MLton
make test-poly  # Poly/ML
make example    # build + run the demo
```

`OP_ADD`/`OP_SUB` operands are parsed with a bounded 32-bit check, so a large
untrusted operand can never raise `Overflow`. This keeps behaviour identical
across MLton (32-bit `int`) and Poly/ML (63-bit `int`): an operand outside the
32-bit range fails the script (`eval` returns `NONE`), just like a non-numeric
operand. A number is an optional `-` followed by digits. A result may leave the
32-bit range; it is then not usable as an operand. `OP_SUB` subtracts the top
item from the one below it, so `3 10 OP_SUB` is `-7`. Test output is byte-identical under both compilers.

## License

MIT
