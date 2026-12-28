# Sepolia request fixtures

Each fixture holds the public parts of a request built by the community wallet
library 11.3.5: V2 calldata and its matching pre-transaction POI bundle, proven
with the current POI circuit.

- `unshield_tx7702.json`: a `RelayAdapt7702.execute` request with nine
  nullifiers and the 13x13 POI circuit, mined on Sepolia in
  `0xa9e70bba63ace8f7f0c3bb3d5ae19530fbbc8a22b06ab882fa1325e3965e9d24`.
- `multi_pure_unshield.json`: a two-transaction batch whose second transaction
  is an unshield with no private outputs, mined on Sepolia in
  `0xeec1e7133e69fc04ec78ece1fd6bb7f97c21506d3bbf65512636c662c337f6d1`.
- `unshield_common.json`: a single-transaction unshield, mined on Sepolia in
  `0x6493c983c2441ac3533dfa582fcb9761403bb16c52106c3c4761bc725e997424`.
