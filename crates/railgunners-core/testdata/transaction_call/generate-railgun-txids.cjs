#!/usr/bin/env node
// Generates `railgun-txids.json` fixtures for `railgunners_core::transaction_call`
// and `railgunners_core::blinded_commitment`.
//
// Expected vectors come from the community engine, not from this repository's
// Rust code:
//   - real Sepolia relay calldata fetched by read-only `eth_getTransactionByHash`
//   - `hashBoundParamsV2` + `getRailgunTransactionIDHex` from
//     `@railgun-community/engine` for every V2 fixture whose minGasPrice fits
//     the engine's uint48 hashing tuple
//   - for the uint72 `minGasPrice` fixture, the engine's uint48 helper cannot
//     encode the value (ethers rejects it), so the bound-params hash is encoded
//     independently with the deployed uint72 ABI tuple from
//     `src/abi/V2.1/RailgunSmartWallet.json`, then passed to the engine's
//     `getRailgunTransactionIDHex`
//   - `BlindedCommitment.getForShieldOrTransact` and `getGlobalTreePosition`
//     from `@railgun-community/engine`
//
// Run from the coordination workspace with the testclient node_modules:
//   NODE_PATH=<testclient>/node_modules node generate-railgun-txids.cjs
//
// The script writes beside itself unless an output path is given as argv[2].

'use strict';

const fs = require('node:fs');
const path = require('node:path');
const ethers = require('ethers');
const engineEntry = require.resolve('@railgun-community/engine');
const engine = require(engineEntry);
const engineDist = path.dirname(engineEntry);
const { hashBoundParamsV2 } = require(path.join(engineDist, 'transaction/bound-params.js'));
const { getRailgunTransactionIDHex } = require(path.join(engineDist, 'transaction/railgun-txid.js'));
const { BlindedCommitment } = require(path.join(engineDist, 'poi/blinded-commitment.js'));
const { getGlobalTreePosition } = require(path.join(engineDist, 'poi/global-tree-position.js'));

const RPC_URL = 'https://ethereum-sepolia-rpc.publicnode.com';
const SEPOLIA_RELAYS = [
  {
    name: 'sepoliaCommonTransact',
    txHash: '0x59f62819ce2a30845de961d62a8f6c053a442c3e793741217d3e87dc884d6a2d',
  },
  {
    name: 'sepoliaRelayAdapt7702Execute',
    txHash: '0x51acfdfdea316f1c5d41e8cb28b0bfb96c8d2bdc4558a3501cc03f75512331f1',
  },
];
const BN254_SCALAR_FIELD_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const UINT48_MAX = (1n << 48n) - 1n;

const fixturesPath = path.join(__dirname, 'fixtures.json');
const outputPath = process.argv[2] || path.join(__dirname, 'railgun-txids.json');

function parseCall(calldata) {
  const selector = calldata.slice(0, 10).toLowerCase();
  const candidates = [
    ['transact', engine.ABIRailgunSmartWallet],
    ['relay', engine.ABIRelayAdapt],
    ['execute', engine.ABIRelayAdapt7702],
    ['execute', engine.ABIRelayAdapt7702_Legacy_PreExecuteNonce],
  ];
  for (const [name, abi] of candidates) {
    const iface = new ethers.Interface(abi);
    const fn = iface.getFunction(name);
    if (fn.selector.toLowerCase() !== selector) continue;
    try {
      return { parsed: iface.parseTransaction({ data: calldata }) };
    } catch {
      // try the next matching overload
    }
  }
  throw new Error(`unsupported calldata selector ${selector}`);
}

function boundParamsForEngine(boundParams) {
  return {
    treeNumber: boundParams.treeNumber,
    minGasPrice: boundParams.minGasPrice,
    unshield: boundParams.unshield,
    chainID: boundParams.chainID,
    adaptContract: boundParams.adaptContract,
    adaptParams: boundParams.adaptParams,
    commitmentCiphertext:
      'length' in boundParams.commitmentCiphertext ? boundParams.commitmentCiphertext : [],
  };
}

function uint72BoundParamsHash(boundParams) {
  const coder = ethers.AbiCoder.defaultAbiCoder();
  const encoded = coder.encode(
    [
      'tuple(uint16 treeNumber, uint72 minGasPrice, uint8 unshield, uint64 chainID, address adaptContract, bytes32 adaptParams, tuple(bytes32[4] ciphertext, bytes32 blindedSenderViewingKey, bytes32 blindedReceiverViewingKey, bytes annotationData, bytes memo)[] commitmentCiphertext)',
    ],
    [boundParams],
  );
  const digest = BigInt(ethers.keccak256(encoded));
  return ethers.toBeHex(digest % BN254_SCALAR_FIELD_MODULUS, 32);
}

function engineTxidHex(transaction, boundParamsHash) {
  const hex = getRailgunTransactionIDHex({
    nullifiers: transaction.nullifiers,
    commitments: transaction.commitments,
    boundParamsHash,
  });
  const stripped = hex.startsWith('0x') ? hex.slice(2) : hex;
  return `0x${stripped.padStart(64, '0')}`;
}

function engineInnerTransactions(parsed) {
  const raw = parsed.args._transactions ?? parsed.args[0];
  return raw.map((transaction) => {
    const boundParams = boundParamsForEngine(transaction.boundParams);
    if (boundParams.minGasPrice > UINT48_MAX) {
      throw new Error('engine uint48 hashing helper cannot encode minGasPrice above uint48');
    }
    const boundParamsHash = ethers.toBeHex(hashBoundParamsV2(boundParams), 32);
    return {
      railgunTxid: engineTxidHex(transaction, boundParamsHash),
      utxoTreeIn: Number(boundParams.treeNumber),
      minGasPrice: boundParams.minGasPrice.toString(),
      boundParamsHash,
    };
  });
}

async function rpc(method, params) {
  const response = await fetch(RPC_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  if (!response.ok) throw new Error(`rpc http error ${response.status}`);
  const body = await response.json();
  if (body.error) throw new Error(`rpc error ${JSON.stringify(body.error)}`);
  return body.result;
}

async function buildRelayFixtures() {
  const relays = [];
  for (const { name, txHash } of SEPOLIA_RELAYS) {
    const tx = await rpc('eth_getTransactionByHash', [txHash]);
    if (!tx || !tx.blockNumber || !tx.input) {
      throw new Error(`relay ${txHash} is not mined or has no calldata`);
    }
    const { parsed } = parseCall(tx.input);
    const transactions = engineInnerTransactions(parsed);
    relays.push({
      name,
      txHash,
      blockNumber: Number.parseInt(tx.blockNumber, 16),
      contract: tx.to.toLowerCase(),
      selector: tx.input.slice(0, 10).toLowerCase(),
      calldata: tx.input,
      transactions,
    });
  }
  return relays;
}

function fixtureTransaction(name, calldata, transactions) {
  return { name, calldata, transactions };
}

function buildSyntheticFixtures() {
  const existing = JSON.parse(fs.readFileSync(fixturesPath, 'utf8'));
  const entries = [];
  for (const key of ['v2RelayAccepted', 'v2TwoTransactions', 'relayAdapt7702Current', 'relayAdapt7702Legacy']) {
    const fixture = existing[key];
    const { parsed } = parseCall(fixture.calldata);
    entries.push(fixtureTransaction(key, fixture.calldata, engineInnerTransactions(parsed)));
  }

  // Existing two-transaction fixture already proves ordering; also rewrite it
  // with distinct non-zero input trees so per-transaction tree extraction is
  // covered independently of transaction order.
  const ordered = existing.v2TwoTransactions.calldata;
  const { parsed } = parseCall(ordered);
  const txs = parsed.args._transactions ?? parsed.args[0];
  const withTrees = txs.map((tx, index) => ({
    proof: {
      a: { x: tx.proof.a.x, y: tx.proof.a.y },
      b: { x: [...tx.proof.b.x], y: [...tx.proof.b.y] },
      c: { x: tx.proof.c.x, y: tx.proof.c.y },
    },
    merkleRoot: tx.merkleRoot,
    nullifiers: [...tx.nullifiers],
    commitments: [...tx.commitments],
    boundParams: {
      treeNumber: index === 0 ? 7 : 9,
      minGasPrice: tx.boundParams.minGasPrice,
      unshield: tx.boundParams.unshield,
      chainID: tx.boundParams.chainID,
      adaptContract: tx.boundParams.adaptContract,
      adaptParams: tx.boundParams.adaptParams,
      commitmentCiphertext: tx.boundParams.commitmentCiphertext.map((entry) => ({
        ciphertext: [...entry.ciphertext],
        blindedSenderViewingKey: entry.blindedSenderViewingKey,
        blindedReceiverViewingKey: entry.blindedReceiverViewingKey,
        annotationData: entry.annotationData,
        memo: entry.memo,
      })),
    },
    unshieldPreimage: {
      npk: tx.unshieldPreimage.npk,
      token: {
        tokenType: tx.unshieldPreimage.token.tokenType,
        tokenAddress: tx.unshieldPreimage.token.tokenAddress,
        tokenSubID: tx.unshieldPreimage.token.tokenSubID,
      },
      value: tx.unshieldPreimage.value,
    },
  }));
  const calldataWithTrees = new ethers.Interface(engine.ABIRailgunSmartWallet)
    .encodeFunctionData('transact', [withTrees]);
  const parsedWithTrees = parseCall(calldataWithTrees);
  entries.push(
    fixtureTransaction(
      'v2TwoTransactionsDifferentTrees',
      calldataWithTrees,
      engineInnerTransactions(parsedWithTrees.parsed),
    ),
  );

  // The v2Accepted fixture has minGasPrice = uint72::MAX, which the engine's
  // uint48 bound-params hasher cannot encode. Encode the hash with the deployed
  // uint72 ABI tuple and derive the txid with the engine txid function.
  const acceptedRaw = parseCall(existing.v2Accepted.calldata).parsed;
  const acceptedTx = (acceptedRaw.args._transactions ?? acceptedRaw.args[0])[0];
  const acceptedBoundParams = boundParamsForEngine(acceptedTx.boundParams);
  const acceptedHash = uint72BoundParamsHash(acceptedBoundParams);
  const uint72Case = {
    name: 'v2AcceptedMinGasPriceAboveUint48',
    calldata: existing.v2Accepted.calldata,
    minGasPrice: acceptedBoundParams.minGasPrice.toString(),
    boundParamsHash: acceptedHash,
    transactions: [
      {
        railgunTxid: engineTxidHex(acceptedTx, acceptedHash),
        utxoTreeIn: Number(acceptedBoundParams.treeNumber),
        minGasPrice: acceptedBoundParams.minGasPrice.toString(),
        boundParamsHash: acceptedHash,
      },
    ],
  };
  return { entries, uint72Case };
}

function buildBlindedCommitmentFixture() {
  const cases = [
    {
      name: 'zeroTree',
      commitment: '0x007aaf0cbee05066820873170e293e44df6766c29da69ac46fd05d4ff2c0a225',
      notePublicKey: '0x0000000000000000000000000000000000000000000000000000000000000007',
      tree: 0,
      index: 1,
    },
    {
      name: 'nonZeroTree',
      commitment: '0x007aaf0cbee05066820873170e293e44df6766c29da69ac46fd05d4ff2c0a225',
      notePublicKey: '0x1d8f60b61c8e0c3d07f7b3f6a5f6e0f2e0e8a4e2d3e8f7b1c2a4d5e6f7a8b9c0',
      tree: 3,
      index: 515,
    },
    {
      name: 'maxInTree',
      commitment: '0x2d19ecebdbe7eaf95d5e36841de3df4fa84f4d978f00aea308f0edb3deb19586',
      notePublicKey: '0x0000000000000000000000000000000000000000000000000000000000000001',
      tree: 65535,
      index: 65535,
    },
  ];
  return cases.map((entry) => {
    const globalTreePosition = getGlobalTreePosition(entry.tree, entry.index);
    const blindedCommitment = BlindedCommitment.getForShieldOrTransact(
      entry.commitment,
      BigInt(entry.notePublicKey),
      globalTreePosition,
    );
    return {
      ...entry,
      globalTreePosition: Number(globalTreePosition),
      blindedCommitment,
    };
  });
}

async function main() {
  const relays = await buildRelayFixtures();
  const { entries, uint72Case } = buildSyntheticFixtures();
  const payload = {
    provenance: {
      engine: {
        package: '@railgun-community/engine',
        version: '9.9.1',
        paths: [
          'dist/transaction/bound-params.js',
          'dist/transaction/railgun-txid.js',
          'dist/poi/blinded-commitment.js',
          'dist/poi/global-tree-position.js',
        ],
      },
      deployedAbi: {
        source: '@railgun-community/engine dist/abi/V2.1/RailgunSmartWallet.json',
        note: 'V2 BoundParams minGasPrice is uint72; the engine hashBoundParamsV2 tuple pins uint48 for encoding and ethers rejects values above uint48',
      },
      rpc: {
        endpoint: RPC_URL,
        method: 'eth_getTransactionByHash',
        relays: SEPOLIA_RELAYS,
      },
      procedure:
        'NODE_PATH=<testclient>/node_modules node generate-railgun-txids.cjs; expected V2 txids and trees from community engine; uint72 case hashes deployed uint72 ABI tuple then calls engine getRailgunTransactionIDHex; blinded commitments from engine BlindedCommitment.getForShieldOrTransact',
    },
    relays,
    fixtures: entries,
    uint72MinGasPriceCase: uint72Case,
    blindedCommitments: buildBlindedCommitmentFixture(),
  };
  fs.writeFileSync(outputPath, `${JSON.stringify(payload, null, 2)}\n`);
  console.log(`wrote ${outputPath}`);
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
