# Engine POI validation fixtures

`poi_validation.json` extracts the calldata and pre-transaction POI bundles from
the MIT-licensed Railgun engine test file
`src/validation/__tests__/poi-validation.test.ts` (Copyright (c) 2022 RAILGUN
Project Contributors). The two cases cover a single V2 transaction and a
three-transaction V2 batch whose third transaction is unshield-only with an
empty `blindedCommitmentsOut` list.

The proofs were produced for the previous POI artifact bundle. They bind to the
calldata leaves and txid Merkle roots, so they must reach Groth16 verification
and fail against the current embedded keys.
