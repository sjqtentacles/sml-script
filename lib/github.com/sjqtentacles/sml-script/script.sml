structure Script :> SCRIPT =
struct
  datatype opcode
    = OP_PUSH of string
    | OP_DUP
    | OP_DROP
    | OP_HASH160
    | OP_EQUAL
    | OP_EQUALVERIFY
    | OP_CHECKSIG
    | OP_CHECKMULTISIG
    | OP_ADD
    | OP_SUB
    | OP_IF
    | OP_ELSE
    | OP_ENDIF
    | OP_RETURN

  type script = opcode list
  type stack  = string list

  (* An optional '-' and digits, and nothing else. *)
  fun isNumeral s =
    let
      val digits = if String.isPrefix "-" s then String.extract (s, 1, NONE) else s
    in digits <> "" andalso CharVector.all Char.isDigit digits end

  (* Parse a numeric operand via IntInf and bound to 32-bit so a large untrusted
     operand never raises Overflow (Int.fromString does past 2^31 on 32-bit
     MLton, but not on 63-bit Poly/ML — a crash and a cross-compiler
     divergence). Out of range is NONE, so the script fails as with any
     non-numeric operand. *)
  fun intOperand s =
    if not (isNumeral s) then NONE
    else case IntInf.fromString s of
        SOME n => if n >= ~2147483648 andalso n <= 2147483647
                  then SOME (n : IntInf.int) else NONE
      | NONE => NONE

  (* A result may leave the 32-bit range, so it stays an IntInf. Negatives are
     written with '-', the form operands are read in. *)
  fun numeral (n : IntInf.int) =
    if n < 0 then "-" ^ IntInf.toString (~ n) else IntInf.toString n

  (* False is the empty string or zero; everything else is true. *)
  fun isTrue s = s <> "" andalso intOperand s <> SOME 0

  (* Pop a count, then that many items. NONE if the count is not a number from
     0 to what is left on the stack. *)
  fun popCounted [] = NONE
    | popCounted (count :: rest) =
        case intOperand count of
          NONE => NONE
        | SOME n =>
            if n < 0 orelse n > IntInf.fromInt (List.length rest) then NONE
            else SOME (n, List.drop (rest, IntInf.toInt n))

  (* Simple hash for OP_HASH160: just a rolling hash of the input *)
  fun hash160 (s : string) : string =
    let
      val n = String.size s
      fun go i acc =
        if i >= n then acc
        else go (i + 1) (Word32.+ (Word32.* (acc, 0w31),
                                   Word32.fromInt (Char.ord (String.sub (s, i)))))
      val h = go 0 0w5381
    in
      Word32.toString h
    end

  (* Evaluate script with given stack. Returns NONE on failure. *)
  fun eval (script : script) (initStack : stack) : stack option =
    let
      fun run [] stk = SOME stk
        | run (oper :: rest) stk =
            case oper of
              OP_RETURN => NONE
            | OP_PUSH v => run rest (v :: stk)
            | OP_DUP =>
                (case stk of
                  [] => NONE
                | top :: _ => run rest (top :: stk))
            | OP_DROP =>
                (case stk of
                  [] => NONE
                | _ :: rest2 => run rest rest2)
            | OP_HASH160 =>
                (case stk of
                  [] => NONE
                | top :: rest2 => run rest (hash160 top :: rest2))
            | OP_EQUAL =>
                (case stk of
                  a :: b :: rest2 =>
                    let val result = if a = b then "1" else "0"
                    in run rest (result :: rest2) end
                | _ => NONE)
            | OP_EQUALVERIFY =>
                (case stk of
                  a :: b :: rest2 =>
                    if a = b then run rest rest2 else NONE
                | _ => NONE)
            | OP_CHECKSIG =>
                (* Stub: consume pubkey and sig, push "1" *)
                (case stk of
                  _ :: _ :: rest2 => run rest ("1" :: rest2)
                | _ => NONE)
            | OP_CHECKMULTISIG =>
                (* Stub: consume n, n keys, m, m sigs and the extra item Bitcoin
                   pops, push "1" *)
                (case popCounted stk of
                  NONE => NONE
                | SOME (n, belowKeys) =>
                    (case popCounted belowKeys of
                      SOME (m, _ :: rest2) =>
                        if m <= n then run rest ("1" :: rest2) else NONE
                    | _ => NONE))
            | OP_ADD =>
                (case stk of
                  a :: b :: rest2 =>
                    (case (intOperand a, intOperand b) of
                      (SOME x, SOME y) => run rest (numeral (x + y) :: rest2)
                    | _ => NONE)
                | _ => NONE)
            | OP_SUB =>
                (* the top item is subtracted from the one below it *)
                (case stk of
                  a :: b :: rest2 =>
                    (case (intOperand a, intOperand b) of
                      (SOME x, SOME y) => run rest (numeral (y - x) :: rest2)
                    | _ => NONE)
                | _ => NONE)
            | OP_IF =>
                (case stk of
                  [] => NONE
                | cond :: rest2 =>
                    let
                      (* Split the remaining ops at matching ELSE/ENDIF *)
                      fun splitAt ops depth ifBranch =
                        case ops of
                          [] => NONE
                        | OP_IF :: tl => splitAt tl (depth + 1) (OP_IF :: ifBranch)
                        | OP_ENDIF :: tl =>
                            if depth = 0 then SOME (List.rev ifBranch, [], tl)
                            else splitAt tl (depth - 1) (OP_ENDIF :: ifBranch)
                        | OP_ELSE :: tl =>
                            if depth = 0 then
                              let
                                fun findEndif ops2 depth2 elseBranch =
                                  case ops2 of
                                    [] => NONE
                                  | OP_IF :: tl2 => findEndif tl2 (depth2 + 1) (OP_IF :: elseBranch)
                                  | OP_ENDIF :: tl2 =>
                                      if depth2 = 0 then SOME (List.rev ifBranch, List.rev elseBranch, tl2)
                                      else findEndif tl2 (depth2 - 1) (OP_ENDIF :: elseBranch)
                                  | hd2 :: tl2 => findEndif tl2 depth2 (hd2 :: elseBranch)
                              in
                                findEndif tl 0 []
                              end
                            else splitAt tl depth (OP_ELSE :: ifBranch)
                        | hd :: tl => splitAt tl depth (hd :: ifBranch)
                    in
                      case splitAt rest 0 [] of
                        NONE => NONE
                      | SOME (ifBranch, elseBranch, after) =>
                          let
                            val branch = if isTrue cond then ifBranch else elseBranch
                          in
                            case run branch rest2 of
                              NONE => NONE
                            | SOME stk2 => run after stk2
                          end
                    end)
            | OP_ELSE => NONE
            | OP_ENDIF => NONE
    in
      run script initStack
    end

  fun p2pk pubkey = [OP_PUSH pubkey, OP_CHECKSIG]

  fun p2pkh pubkeyHash =
    [OP_DUP, OP_HASH160, OP_PUSH pubkeyHash, OP_EQUALVERIFY, OP_CHECKSIG]

  (* Push data in serialized form: a '%' and any character that is not visible
     ASCII become %HH, so that a push is always a single token. *)
  fun escape s =
    let
      fun hex n = String.str (String.sub ("0123456789ABCDEF", n))
      fun esc c =
        if Char.isGraph c andalso c <> #"%" then String.str c
        else "%" ^ hex (Char.ord c div 16) ^ hex (Char.ord c mod 16)
    in String.translate esc s end

  (* A '%' without two hex digits after it stands for itself. *)
  fun unescape s =
    let
      fun value c =
        if Char.isDigit c then Char.ord c - 48 else Char.ord (Char.toUpper c) - 55
      fun go (#"%" :: a :: b :: rest, acc) =
            if Char.isHexDigit a andalso Char.isHexDigit b
            then go (rest, Char.chr (value a * 16 + value b) :: acc)
            else go (a :: b :: rest, #"%" :: acc)
        | go (c :: rest, acc) = go (rest, c :: acc)
        | go ([], acc) = String.implode (List.rev acc)
    in go (String.explode s, []) end

  fun opToString (OP_PUSH s) = "PUSH:" ^ escape s
    | opToString OP_DUP = "DUP"
    | opToString OP_DROP = "DROP"
    | opToString OP_HASH160 = "HASH160"
    | opToString OP_EQUAL = "EQUAL"
    | opToString OP_EQUALVERIFY = "EQUALVERIFY"
    | opToString OP_CHECKSIG = "CHECKSIG"
    | opToString OP_CHECKMULTISIG = "CHECKMULTISIG"
    | opToString OP_ADD = "ADD"
    | opToString OP_SUB = "SUB"
    | opToString OP_IF = "IF"
    | opToString OP_ELSE = "ELSE"
    | opToString OP_ENDIF = "ENDIF"
    | opToString OP_RETURN = "RETURN"

  fun serialize (script : script) : string =
    String.concatWith " " (List.map opToString script)

  fun parseOp tok =
    if String.isPrefix "PUSH:" tok
    then SOME (OP_PUSH (unescape (String.extract (tok, 5, NONE))))
    else
      case tok of
        "DUP"          => SOME OP_DUP
      | "DROP"         => SOME OP_DROP
      | "HASH160"      => SOME OP_HASH160
      | "EQUAL"        => SOME OP_EQUAL
      | "EQUALVERIFY"  => SOME OP_EQUALVERIFY
      | "CHECKSIG"     => SOME OP_CHECKSIG
      | "CHECKMULTISIG"=> SOME OP_CHECKMULTISIG
      | "ADD"          => SOME OP_ADD
      | "SUB"          => SOME OP_SUB
      | "IF"           => SOME OP_IF
      | "ELSE"         => SOME OP_ELSE
      | "ENDIF"        => SOME OP_ENDIF
      | "RETURN"       => SOME OP_RETURN
      | _              => NONE

  fun deserialize (str : string) : script option =
    if str = "" then SOME []
    else
      let
        val tokens = String.tokens Char.isSpace str
        fun parseAll [] = SOME []
          | parseAll (t :: ts) =
              case parseOp t of
                NONE => NONE
              | SOME opcode =>
                  case parseAll ts of
                    NONE => NONE
                  | SOME rest => SOME (opcode :: rest)
      in
        parseAll tokens
      end
end
