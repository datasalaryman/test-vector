import { beforeAll, expect, test } from "bun:test";
import { createHash } from "crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import { FailedTransactionMetadata, LiteSVM } from "litesvm";
import { getTransactionDecoder } from "@solana/kit";
import {
  Address,
  Keypair,
  SystemProgram,
  Transaction,
  type TransactionSigner,
} from "@solana/web3.js";
import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  createAssociatedTokenAccountInstruction,
  createInitializeMint2Instruction,
  createMintToInstruction,
  createTransferInstruction,
  getAssociatedTokenAddressSync,
  MINT_SIZE,
  TOKEN_PROGRAM_ID,
} from "@solana/spl-token";

import {
  createInitializeEd25519,
  ED25519,
  ed25519Identity,
  signAdvanceInstructionEd25519,
} from "../vendor/vector/sdk/ts/src/schemes/ed25519.ts";
import { advanceVectorDigest } from "../vendor/vector/sdk/ts/src/digest.ts";
import {
  createCloseSubinstruction,
  createPassthroughInstruction,
} from "../vendor/vector/sdk/ts/src/instructions.ts";
import {
  deserializeVectorAccount,
  findVectorPda,
} from "../vendor/vector/sdk/ts/src/scheme.ts";

const VECTOR_DEPLOY_DIR = "vendor/vector/target/deploy";
const VECTOR_ED25519_SO = `${VECTOR_DEPLOY_DIR}/vector_ed25519.so`;

const MAKER_VECTOR_KEY = new Uint8Array(32);
MAKER_VECTOR_KEY[31] = 1;
const CLOSE_VECTOR_KEY = new Uint8Array(32);
CLOSE_VECTOR_KEY[31] = 3;

let svm: LiteSVM;
let maker: Keypair;
let taker: Keypair;
let makerIdentity: Uint8Array;
let vectorPda: Address;
let makerTokenA: Address;
let takerTokenA: Address;
let makerTokenB: Address;
let takerTokenB: Address;

beforeAll(async () => {
  installWeb3AddressShims(Address);

  svm = new LiteSVM().withTransactionHistory(0n);
  svm.addProgramFromFile(ED25519.programId.toBase58() as never, VECTOR_ED25519_SO);

  maker = await Keypair.fromSeed(MAKER_VECTOR_KEY);
  taker = await seededKeypair(2);
  svm.airdrop(maker.address.toBase58() as never, 10_000_000_000n as never);
  svm.airdrop(taker.address.toBase58() as never, 1_000_000_000n as never);

  makerIdentity = ed25519Identity(MAKER_VECTOR_KEY);
  [vectorPda] = findVectorPda(ED25519, makerIdentity);

  const mintA = await Keypair.generate();
  const mintB = await Keypair.generate();
  const rentExemptMintLamports = svm.minimumBalanceForRentExemption(BigInt(MINT_SIZE));

  makerTokenA = getAssociatedTokenAddressSync(
    mintA.address,
    vectorPda,
    true,
    TOKEN_PROGRAM_ID,
    ASSOCIATED_TOKEN_PROGRAM_ID
  );
  takerTokenA = getAssociatedTokenAddressSync(mintA.address, taker.address);
  makerTokenB = getAssociatedTokenAddressSync(
    mintB.address,
    vectorPda,
    true,
    TOKEN_PROGRAM_ID,
    ASSOCIATED_TOKEN_PROGRAM_ID
  );
  takerTokenB = getAssociatedTokenAddressSync(mintB.address, taker.address);

  await sendTransaction(
    new Transaction().add(
      SystemProgram.createAccount({
        fromPubkey: maker.address,
        newAccountPubkey: mintA.address,
        lamports: rentExemptMintLamports,
        space: MINT_SIZE,
        programId: TOKEN_PROGRAM_ID,
      }),
      createInitializeMint2Instruction(mintA.address, 6, maker.address, null),
      SystemProgram.createAccount({
        fromPubkey: maker.address,
        newAccountPubkey: mintB.address,
        lamports: rentExemptMintLamports,
        space: MINT_SIZE,
        programId: TOKEN_PROGRAM_ID,
      }),
      createInitializeMint2Instruction(mintB.address, 6, maker.address, null),
      createAssociatedTokenAccountInstruction(
        maker.address,
        makerTokenA,
        vectorPda,
        mintA.address
      ),
      createAssociatedTokenAccountInstruction(
        maker.address,
        takerTokenA,
        taker.address,
        mintA.address
      ),
      createAssociatedTokenAccountInstruction(
        maker.address,
        makerTokenB,
        vectorPda,
        mintB.address
      ),
      createAssociatedTokenAccountInstruction(
        maker.address,
        takerTokenB,
        taker.address,
        mintB.address
      ),
      createMintToInstruction(mintA.address, makerTokenA, maker.address, 1_000_000n),
      createMintToInstruction(mintB.address, takerTokenB, maker.address, 2_000_000n)
    ),
    [maker, mintA, mintB]
  );
});

test("Ed25519 Vector authorizes a maker/taker token transfer workflow", async () => {
  await sendTransaction(
    new Transaction().add(createInitializeEd25519(maker.address, makerIdentity)),
    [maker]
  );

  const vectorAccount = svm.getAccount(vectorPda.toBase58() as never);
  expect(vectorAccount).not.toBeNull();
  const currentNonce = deserializeVectorAccount(vectorAccount!.data).nonce;

  const makerSends = 250_000n;
  const takerSends = 500_000n;

  const makerTransfer = createTransferInstruction(
    makerTokenA,
    takerTokenA,
    vectorPda,
    makerSends
  );
  const takerTransfer = createTransferInstruction(
    takerTokenB,
    makerTokenB,
    taker.address,
    takerSends
  );
  const passthrough = createPassthroughInstruction(ED25519, makerIdentity, [
    makerTransfer,
  ]);

  // Maker signs the exact transaction layout off-chain. The taker can only add
  // their transaction signature; changing either transfer invalidates Vector.
  const advance = signAdvanceInstructionEd25519(
    MAKER_VECTOR_KEY,
    currentNonce,
    [],
    [passthrough, takerTransfer],
    maker.address
  );

  await sendTransaction(new Transaction().add(advance, passthrough, takerTransfer), [
    maker,
    taker,
  ]);

  expect(await tokenAmount(makerTokenA)).toBe(1_000_000n - makerSends);
  expect(await tokenAmount(takerTokenA)).toBe(makerSends);
  expect(await tokenAmount(takerTokenB)).toBe(2_000_000n - takerSends);
  expect(await tokenAmount(makerTokenB)).toBe(takerSends);

  const nextVectorAccount = svm.getAccount(vectorPda.toBase58() as never);
  expect(nextVectorAccount).not.toBeNull();
  expect(deserializeVectorAccount(nextVectorAccount!.data).nonce).toEqual(
    advanceVectorDigest(
      ED25519,
      currentNonce,
      makerIdentity,
      [],
      [passthrough, takerTransfer],
      maker.address
    )
  );
});

test("Ed25519 Vector authority can close the PDA without the counterparty signer", async () => {
  const closeAuthority = await Keypair.fromSeed(CLOSE_VECTOR_KEY);
  svm.airdrop(closeAuthority.address.toBase58() as never, 1_000_000_000n as never);

  const closeIdentity = ed25519Identity(CLOSE_VECTOR_KEY);
  const [closeVectorPda] = findVectorPda(ED25519, closeIdentity);

  await sendTransaction(
    new Transaction().add(createInitializeEd25519(closeAuthority.address, closeIdentity)),
    [closeAuthority]
  );

  const vectorAccount = svm.getAccount(closeVectorPda.toBase58() as never);
  expect(vectorAccount).not.toBeNull();
  const currentNonce = deserializeVectorAccount(vectorAccount!.data).nonce;
  const vectorLamports = vectorAccount!.lamports;
  const authorityLamportsBeforeClose = accountLamports(closeAuthority.address);

  const close = createCloseSubinstruction(
    ED25519,
    closeIdentity,
    closeAuthority.address
  );
  const passthrough = createPassthroughInstruction(ED25519, closeIdentity, [close]);
  const advance = signAdvanceInstructionEd25519(
    CLOSE_VECTOR_KEY,
    currentNonce,
    [],
    [passthrough],
    closeAuthority.address
  );

  await sendTransaction(new Transaction().add(advance, passthrough), [closeAuthority]);

  expect(svm.getAccount(closeVectorPda.toBase58() as never)?.exists).toBe(false);
  expect(accountLamports(closeAuthority.address)).toBeGreaterThan(
    authorityLamportsBeforeClose
  );
  expect(accountLamports(closeAuthority.address)).toBeLessThanOrEqual(
    authorityLamportsBeforeClose + vectorLamports
  );
});

async function sendTransaction(tx: Transaction, signers: TransactionSigner[]) {
  tx.feePayer = signers[0].address;
  tx.recentBlockhash = svm.latestBlockhash() as string;
  await tx.sign(...signers);
  const encoded = await tx.serialize();
  const decoded = getTransactionDecoder().decode(encoded);
  const result = svm.sendTransaction(decoded);

  if (result instanceof FailedTransactionMetadata) {
    throw new Error(
      `Transaction failed: ${result.err().toString()}\n${result
        .meta()
        .prettyLogs()}`
    );
  }

  return result;
}

async function tokenAmount(address: Address): Promise<bigint> {
  const account = svm.getAccount(address.toBase58() as never);
  expect(account).not.toBeNull();
  const data = account!.data;
  let amount = 0n;
  for (let i = 0; i < 8; i++) {
    amount |= BigInt(data[64 + i]) << BigInt(8 * i);
  }
  return amount;
}

function accountLamports(address: Address): bigint {
  const account = svm.getAccount(address.toBase58() as never);
  expect(account).not.toBeNull();
  return account!.lamports;
}

async function seededKeypair(byte: number): Promise<Keypair> {
  const seed = new Uint8Array(32);
  seed[0] = byte;
  return Keypair.fromSeed(seed);
}

function installWeb3AddressShims(AddressClass: typeof Address) {
  if (!(AddressClass.prototype as { toBuffer?: () => Buffer }).toBuffer) {
    (AddressClass.prototype as { toBuffer: () => Buffer }).toBuffer = function () {
      return Buffer.from(this.toBytes());
    };
  }

  if (!(AddressClass as unknown as { findProgramAddressSync?: unknown }).findProgramAddressSync) {
    (AddressClass as unknown as {
      findProgramAddressSync: (seeds: Uint8Array[], programId: Address) => [Address, number];
    }).findProgramAddressSync = (seeds, programId) => {
      const marker = new TextEncoder().encode("ProgramDerivedAddress");
      const programBytes = programId.toBytes();
      const buffer = new Uint8Array(
        seeds.reduce((length, seed) => length + seed.length, 0) +
          1 +
          programBytes.length +
          marker.length
      );
      let offset = 0;
      for (const seed of seeds) {
        buffer.set(seed, offset);
        offset += seed.length;
      }
      const bumpOffset = offset++;
      buffer.set(programBytes, offset);
      offset += programBytes.length;
      buffer.set(marker, offset);

      for (let bump = 255; bump >= 0; bump--) {
        buffer[bumpOffset] = bump;
        const hash = new Uint8Array(createHash("sha256").update(buffer).digest());
        try {
          ed25519.Point.fromBytes(hash);
        } catch {
          return [new AddressClass(hash), bump] as [Address, number];
        }
      }

      throw new Error("Unable to find a viable PDA bump seed");
    };
  }
}
