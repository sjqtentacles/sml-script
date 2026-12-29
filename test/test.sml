structure ScriptTests =
struct
  fun run () =
    let
      open Script
    in
      Harness.section "OP_PUSH and OP_DUP";
      let
        val stk0 = eval [OP_PUSH "hello"] []
      in
        Harness.check "push to stack" (stk0 = SOME ["hello"]);
        let
          val stk1 = eval [OP_PUSH "hello", OP_DUP] []
        in
          Harness.check "dup" (stk1 = SOME ["hello", "hello"])
        end
      end;

      Harness.section "OP_EQUAL and OP_EQUALVERIFY";
      Harness.check "equal same" (eval [OP_PUSH "a", OP_PUSH "a", OP_EQUAL] [] = SOME ["1"]);
      Harness.check "equal diff" (eval [OP_PUSH "a", OP_PUSH "b", OP_EQUAL] [] = SOME ["0"]);
      Harness.check "equalverify pass" (eval [OP_PUSH "x", OP_PUSH "x", OP_EQUALVERIFY] [] = SOME []);
      Harness.check "equalverify fail" (eval [OP_PUSH "x", OP_PUSH "y", OP_EQUALVERIFY] [] = NONE);

      Harness.section "OP_ADD and OP_SUB";
      Harness.check "add" (eval [OP_PUSH "3", OP_PUSH "4", OP_ADD] [] = SOME ["7"]);
      Harness.check "sub" (eval [OP_PUSH "3", OP_PUSH "10", OP_SUB] [] = SOME ["-7"]);
      Harness.check "sub takes the top from the item below" (eval [OP_PUSH "10", OP_PUSH "3", OP_SUB] [] = SOME ["7"]);
      Harness.check "sub on an initial stack, top first" (eval [OP_SUB] ["3", "10", "x"] = SOME ["7", "x"]);

      (* Int.fromString raises Overflow past 2^31 on MLton (32-bit int) but not
         on Poly/ML (63-bit int): a crash AND a byte-identical divergence. An
         oversized numeric operand must fail the script (eval => NONE, the
         documented failure), never raise Overflow. *)
      Harness.section "OP_ADD/OP_SUB overflow guard";
      let
        fun outcome thunk =
          (thunk (); "ran") handle Overflow => "overflow" | _ => "other"
      in
        (* 2^31 (2147483648) — the boundary that overflows 32-bit int. *)
        Harness.check "add oversized operand never raises Overflow"
          (outcome (fn () => eval [OP_PUSH "2147483648", OP_PUSH "1", OP_ADD] []) = "ran");
        Harness.check "add oversized first operand -> NONE"
          (eval [OP_PUSH "2147483648", OP_PUSH "1", OP_ADD] [] = NONE);
        Harness.check "add oversized second operand -> NONE"
          (eval [OP_PUSH "1", OP_PUSH "2147483648", OP_ADD] [] = NONE);
        Harness.check "sub oversized operand never raises Overflow"
          (outcome (fn () => eval [OP_PUSH "999999999999", OP_PUSH "1", OP_SUB] []) = "ran");
        Harness.check "sub 12-digit operand -> NONE"
          (eval [OP_PUSH "999999999999", OP_PUSH "1", OP_SUB] [] = NONE);
        (* In-range operands still evaluate normally. *)
        Harness.check "add in-range still works"
          (eval [OP_PUSH "1000000", OP_PUSH "2000000", OP_ADD] [] = SOME ["3000000"])
      end;

      Harness.section "OP_RETURN";
      Harness.check "return fails" (eval [OP_PUSH "x", OP_RETURN] [] = NONE);

      Harness.section "OP_HASH160";
      let
        val h = case eval [OP_PUSH "hello", OP_HASH160] [] of
                  SOME [v] => v
                | _ => ""
      in
        Harness.check "hash160 produces a value" (h <> "");
        Harness.check "hash160 deterministic"
          (eval [OP_PUSH "hello", OP_HASH160] [] = eval [OP_PUSH "hello", OP_HASH160] [])
      end;

      Harness.section "P2PK template";
      let
        val scr = p2pk "mypubkey"
        val result = eval scr ["mysig"]
      in
        Harness.check "p2pk eval" (result = SOME ["1"]);
        Harness.check "p2pk pushes the key" (scr = [OP_PUSH "mypubkey", OP_CHECKSIG]);
        Harness.check "p2pk without a signature fails" (eval scr [] = NONE)
      end;

      Harness.section "README usage";
      let
        val lock = p2pkh "83E10AF3"
      in
        Harness.check "p2pkh accepts the key" (eval lock ["mypubkey", "mysig"] = SOME ["1"]);
        Harness.check "the key must be on top" (eval lock ["mysig", "mypubkey"] = NONE);
        Harness.checkString "serialize"
          ("PUSH:hello DUP EQUAL", serialize [OP_PUSH "hello", OP_DUP, OP_EQUAL])
      end;

      Harness.section "serialize / deserialize";
      let
        val scr = [OP_DUP, OP_HASH160, OP_PUSH "abc", OP_EQUALVERIFY, OP_CHECKSIG]
        val s = serialize scr
        val scr2 = deserialize s
      in
        Harness.check "serialize roundtrip" (scr2 = SOME scr)
      end;

      Harness.section "results beyond 32 bits";
      let
        fun calc (a, b, oper) = eval [OP_PUSH a, OP_PUSH b, oper] [] handle Overflow => NONE
      in
        Harness.check "2147483647 + 1"
          (calc ("2147483647", "1", OP_ADD) = SOME ["2147483648"]);
        Harness.check "2147483647 + 0"
          (calc ("2147483647", "0", OP_ADD) = SOME ["2147483647"]);
        Harness.check "-2147483648 + -2147483648"
          (calc ("-2147483648", "-2147483648", OP_ADD) = SOME ["-4294967296"]);
        Harness.check "both limits subtracted"
          (calc ("-2147483648", "-2147483648", OP_SUB) = SOME ["0"]
           andalso calc ("2147483647", "-2147483648", OP_SUB) = SOME ["4294967295"]
           andalso calc ("-2147483648", "2147483647", OP_SUB) = SOME ["-4294967295"]);
        Harness.check "such a result is not an operand"
          ((eval [OP_PUSH "2147483647", OP_PUSH "1", OP_ADD, OP_PUSH "1", OP_ADD] []
             handle Overflow => SOME []) = NONE)
      end;

      Harness.section "numeric operands";
      let
        fun plus0 s = eval [OP_PUSH s, OP_PUSH "0", OP_ADD] []
      in
        List.app (fn s => Harness.check ("not a number: \"" ^ String.toString s ^ "\"")
                                        (plus0 s = NONE))
          ["3x", " 3", "3 ", "+3", "~3", "", "-", "--3", "3.0", "\n3"];
        Harness.check "leading zeros" (plus0 "007" = SOME ["7"]);
        Harness.check "minus zero" (plus0 "-0" = SOME ["0"]);
        Harness.check "a negative result is written with -" (plus0 "-2" = SOME ["-2"]);
        Harness.check "a negative result equals the same number pushed"
          (eval [OP_PUSH "-5", OP_PUSH "3", OP_ADD, OP_PUSH "-2", OP_EQUAL] [] = SOME ["1"])
      end;

      Harness.section "OP_IF conditions";
      let
        fun branch pushes =
          eval (pushes @ [OP_IF, OP_PUSH "yes", OP_ELSE, OP_PUSH "no", OP_ENDIF]) []
      in
        Harness.check "1 + 1 is true" (branch [OP_PUSH "1", OP_PUSH "1", OP_ADD] = SOME ["yes"]);
        List.app (fn s => Harness.check ("true: " ^ s) (branch [OP_PUSH s] = SOME ["yes"]))
          ["1", "2", "-1", "abc", "99999999999"];
        List.app (fn s => Harness.check ("false: \"" ^ s ^ "\"") (branch [OP_PUSH s] = SOME ["no"]))
          ["0", "", "00", "-0"]
      end;

      Harness.section "OP_CHECKMULTISIG stack use";
      let
        (* the list head is the top: n, keys, m, sigs, extra item, what is below *)
        fun multi stk = eval [OP_CHECKMULTISIG] stk
      in
        Harness.check "empty stack" (multi [] = NONE);
        Harness.check "1 of 2" (multi ["2", "k2", "k1", "1", "s1", "0"] = SOME ["1"]);
        Harness.check "items below are kept"
          (multi ["2", "k2", "k1", "2", "s2", "s1", "0", "a", "b"] = SOME ["1", "a", "b"]);
        Harness.check "0 of 0" (multi ["0", "0", "x"] = SOME ["1"]);
        Harness.check "m over n" (multi ["1", "k1", "2", "s2", "s1", "0"] = NONE);
        Harness.check "too few keys" (multi ["3", "k2", "k1"] = NONE);
        Harness.check "no m" (multi ["2", "k2", "k1"] = NONE);
        Harness.check "too few signatures" (multi ["2", "k2", "k1", "2", "s1"] = NONE);
        Harness.check "extra item missing" (multi ["1", "k1", "1", "s1"] = NONE);
        Harness.check "count not a number" (multi ["x", "k1", "1", "s1", "0"] = NONE);
        Harness.check "negative count" (multi ["-1", "k1", "1", "s1", "0"] = NONE)
      end;

      Harness.section "serialized push data";
      let
        fun trip s = deserialize (serialize [OP_PUSH s, OP_DUP]) = SOME [OP_PUSH s, OP_DUP]
      in
        Harness.checkString "plain data is unchanged"
          ("PUSH:deadbeef DUP", serialize [OP_PUSH "deadbeef", OP_DUP]);
        Harness.checkString "a space is escaped" ("PUSH:a%20b", serialize [OP_PUSH "a b"]);
        List.app (fn s => Harness.check ("round-trips \"" ^ String.toString s ^ "\"") (trip s))
          ["a b", "", " ", "a\tb\n", "100%", "%20", "%", "PUSH:x", "\000\255"];
        Harness.check "all 256 characters round-trip"
          (trip (CharVector.tabulate (256, Char.chr)));
        Harness.check "a lone % stands for itself"
          (deserialize "PUSH:50% PUSH:%zz" = SOME [OP_PUSH "50%", OP_PUSH "%zz"]);
        Harness.check "newlines and tabs separate"
          (deserialize "DUP\n\tPUSH:a\r\nDROP\n" = SOME [OP_DUP, OP_PUSH "a", OP_DROP]);
        Harness.check "unknown name" (deserialize "DUP NOPE" = NONE)
      end
    end
end
