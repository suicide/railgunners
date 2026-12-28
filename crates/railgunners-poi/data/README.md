# Embedded POI verification keys

`POI_3x3/vkey.json` and `POI_13x13/vkey.json` are the current RAILGUN V2 proof
of innocence verification keys embedded by the optional `proof-verifier`
feature. They are copied byte-for-byte from the community artifact bundle:

`artifacts-v2.1/QmZ2MyM6TKxffkv6stuo2hFwmUfs3q4xgMYN164Sje8new/{POI_3x3,POI_13x13}/vkey.json`

in the community `railgunners-testclient` artifact cache, selected by
`@railgun-community/wallet` 11.2.0.

Pinned SHA-256 values (matching the embedded bytes, without a trailing newline):

- `POI_3x3/vkey.json`: `1b0cb0ddc44c39f24c4ce1285e21f526f64161bc8ef1fbbbd3325ddf5e597704`
- `POI_13x13/vkey.json`: `83ee1483195cd060ea589ee7588fec88b14862fc72989e7bb12335c012f810a0`

Older `poi-nov-2-23` keys have different delta/IC values and must not be
substituted for these files.
