# Security policy

pqrkit has not been audited independently. The session protocol has no formal proof.

## Reporting

Report vulnerabilities privately through the repository's **Security > Report a vulnerability** page. Please do not open a public issue.

## Protects against

- reading or changing sealed data without the key, including by a future quantum computer
- moving a ciphertext to another record, tenant or purpose, if `context` names it
- removing, repeating or reordering parts of a file
- recording a session now and stealing the long-term keys later

## Does not protect against

- an attacker who controls the running application: they can call `open` themselves
- a stolen keyring together with its password or wrapping key (and the device key, if bound)
- on Windows, a program running as the same user: DPAPI unlocks the device key for it
- an unknown sender: `sealTo` proves nothing about who encrypted the data
- metadata: length, key id, message number and timing are visible
- keys that survive in memory dumps, swap, snapshots or old copies of the keyring file
- replacement of a sealed value by an older one that was sealed with the same context

Secrets held by the core are erased after use. Copies made by the JavaScript or Python runtime, plaintext and some library internals are not.
