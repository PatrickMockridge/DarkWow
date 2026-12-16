# Public-key binding in circuits

A `constrain_equal_base(A, B)` where the prover chooses **both** operands proves nothing: the
equality holds for any secret, so the verifier learns nothing from it. This is the defect recorded
as `OBL-Z9`. The rule is the opposite of the one this page used to state.

## The rule

- **Sound — derive-and-expose.** `pub = ec_mul_base(secret, K); constrain_instance(ec_get_x(pub))`.
  The exposed value is computed *from* a witness, so publishing it proves the prover knows a secret
  under which it is that value. The host compares it with the stored record, and the comparison
  means something. `ec_get_x`/`ec_get_y` exposed directly requires no additional
  `constrain_equal_base`.
- **Sound — witness against a computed value or constant.** A `constrain_equal_base(derived, ONE)`
  or an equality where one side is a literal or named constant pins the witness.
- **Unsound — witness against witness.** A `constrain_equal_base(ec_get_x(ec_mul_base(s, K)), pub_x)`
  where `pub_x` is a free witness, and neither operand is exposed. Both operands are the prover's
  to choose, so the constraint is satisfied for any `s`, and the entrypoint has no exposed value
  to compare against chain state.

## The check

`hooks/pre-commit` passes staged `.zk` files to `scripts/check-pubkey-binding.sh`. The checker
scans for the witness-vs-witness shape and rejects any finding not adjudicated in
`script/circuit_pubkey_binding_exceptions.txt`. It prints each finding as
`FAIL: <file>:<line>: <detail>` and blocks the commit. The exception file is a ratchet: each entry
records the mechanism that makes the site sound, or the register row that schedules its repair;
an entry that no longer matches a finding is itself reported.

Run it directly with `scripts/check-pubkey-binding.sh` (all circuits) or with file arguments.
The checker carries a negative control that plants a vacuous binding and requires a non-zero
exit, and a clean fixture that must pass.

## Why this page changed

This page previously described the inverse rule — that an exposed `ec_get_x` result without a
`constrain_equal_base` was vulnerable, and that the hook rejected it. For most of the hook's life
that rule was enforced, rejecting sound derive-and-expose circuits while accepting the
witness-vs-witness defect it named. The rule was reversed on 2026-09-23; the hook now defers to
the checker above. The full adjudication of the old candidates is in the checker's exception file
and the register.

## See also

- [Security Analysis: Issue 19](security-analysis.md#issue-19--missing-public-key-constraint--major----fixed-in-circuits-below)
- [Writing ZK Proofs](../zkas/writing-zk-proofs.md)
- [ZKas Compiler](../zkas/zkas.md)
