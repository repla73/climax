# Historical partial target: rejection fixture

This committed Round-3 target deliberately contains an incomplete inventory.
`old_updater_local_partial_target_and_witness_are_rejected` proves it cannot
satisfy the sealed update boundary. It is no longer a positive staging fixture.

The historical sealed inventory is checked by digest. Positive integration tests require the original externally supplied target and witness.

The duplicate hashed target path supports Tough's consistent snapshots.
All signing keys and roots are public deterministic test material. These
fixtures provide no production release, installation or activation authority.
