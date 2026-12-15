import { createHash } from 'node:crypto';
import {
  createPublicClient, decodeEventLog, encodeFunctionData, http, parseAbi, toHex, verifyMessage,
} from 'viem';
import { arcTestnet } from 'viem/chains';

export const ARC_CHAIN_ID = 5042002;
export const ARC_USDC = '0x3600000000000000000000000000000000000000';
export const CONFIRMATIONS = 3n;
export const transferAbi = parseAbi([
  'function transfer(address to,uint256 amount) returns (bool)',
  'event Transfer(address indexed from,address indexed to,uint256 value)',
]);
const balanceAbi = parseAbi(['function balanceOf(address account) view returns (uint256)']);

export function paymentError(status, message, reason) {
  return Object.assign(new Error(message), { status, reason, expose: true });
}

export function atomicAmount(value) {
  if (typeof value !== 'string' || !/^(?:0|[1-9][0-9]{0,2})(?:\.[0-9]{1,6})?$/.test(value)) {
    throw paymentError(400, 'Enter a USDC amount with up to six decimal places.', 'amount_invalid');
  }
  const [whole, fraction = ''] = value.split('.');
  const amount = BigInt(whole) * 1000000n + BigInt(fraction.padEnd(6, '0'));
  if (amount < 1n || amount > 100000000n) {
    throw paymentError(400, 'Enter between 0.000001 and 100 USDC.', 'amount_limit');
  }
  return String(amount);
}

export function displayAmount(raw) {
  const amount = BigInt(raw);
  const fraction = (amount % 1000000n).toString().padStart(6, '0').replace(/0+$/, '');
  return String(amount / 1000000n) + (fraction ? '.' + fraction : '');
}

export function authorizationMessage(intent, origin) {
  const who = intent.recipient_discord_id ? ['Recipient Discord ID: ' + intent.recipient_discord_id] :
    intent.recipient_username ? ['Recipient Rails username: @' + intent.recipient_username] : [];
  return [
    'Authorize this Rails payment', 'Origin: ' + origin,
    'Environment: ' + (intent.provider === 'mock' ? 'simulation only' : 'Arc Testnet'),
    'Intent: ' + intent.id, 'Sender Rails account: ' + intent.sender_id,
    'Sender wallet: ' + intent.sender_address, ...who,
    'Recipient wallet: ' + intent.recipient_address,
    'Amount: ' + displayAmount(intent.amount_atomic) + ' USDC (' + intent.amount_atomic + ' atomic units)',
    'Platform fee: 0 USDC', 'Chain ID: ' + ARC_CHAIN_ID, 'Token: ' + ARC_USDC,
    'Wallet gas: ' + (intent.provider === 'mock' ? 'none' : 'separate, shown by your wallet'),
    'Expires: ' + new Date(intent.expires_at).toISOString(), 'Nonce: ' + intent.challenge_nonce,
  ].join('\n');
}

export async function validAuthorization(intent, origin, signature) {
  if (typeof signature !== 'string' || !/^0x[\da-fA-F]{130}$/.test(signature)) return false;
  try {
    return await verifyMessage({ address: intent.sender_address, message: authorizationMessage(intent, origin), signature });
  } catch { return false; }
}

// Standard ERC-20 arguments followed by an opaque 32-byte intent commitment.
// Arc's ERC-20 interface accepts the suffix. The exact bytes are also simulated
// before releasing the transaction to the wallet. No social identifiers go on chain.
export function transferData(intent) {
  const data = encodeFunctionData({
    abi: transferAbi, functionName: 'transfer', args: [intent.recipient_address, BigInt(intent.amount_atomic)],
  });
  return data + createHash('sha256').update('rails-arc-payment-v1|' + intent.id + '|' + intent.challenge_nonce).digest('hex');
}

export function preparedTransaction(intent) {
  return { from: intent.sender_address, to: ARC_USDC, value: '0x0', data: transferData(intent),
    chainId: toHex(ARC_CHAIN_ID), nonce: toHex(BigInt(intent.transaction_nonce)) };
}

function equalHex(left, right) {
  return typeof left === 'string' && typeof right === 'string' && left.toLowerCase() === right.toLowerCase();
}

function missing(error) {
  return ['TransactionNotFoundError','TransactionReceiptNotFoundError','BlockNotFoundError'].includes(error?.name);
}

export class MockPaymentProvider {
  name = 'mock';
  async prepareAuthorization() { return {}; }
  async inspect(intent) { return { outcome: 'settled', reference: 'sim-' + intent.id }; }
}

export class ArcTestnetPaymentProvider {
  name = 'arc-testnet';
  constructor(client) { this.client = client; }

  async assertChain() {
    if (await this.client.getChainId() !== ARC_CHAIN_ID) throw paymentError(503, 'Arc Testnet chain verification failed.');
  }

  async balance(address) {
    try {
      await this.assertChain();
      return await this.readBalance(address);
    } catch {
      throw paymentError(503, 'Arc Testnet balance is unavailable. Try again shortly.');
    }
  }

  readBalance(address) {
    return this.client.readContract({ address: ARC_USDC, abi: balanceAbi, functionName: 'balanceOf', args: [address] });
  }

  async inboundTransfers(hash, addresses) {
    await this.assertChain();
    const receipt = await this.client.getTransactionReceipt({ hash }).catch(error => {
      if (missing(error)) throw paymentError(404, 'This receipt is unavailable on Arc Testnet.');
      throw error;
    });
    if (receipt.status !== 'success' || !equalHex(receipt.transactionHash, hash) || !receipt.blockHash ||
        receipt.blockNumber == null) throw paymentError(409, 'This transfer has no matching successful receipt.');
    const [block, tip] = await Promise.all([
      this.client.getBlock({ blockNumber: receipt.blockNumber }), this.client.getBlockNumber({ cacheTime: 0 }),
    ]);
    if (block.number !== receipt.blockNumber || !equalHex(block.hash, receipt.blockHash) ||
        tip - receipt.blockNumber + 1n < CONFIRMATIONS) throw paymentError(409, 'Wait for a canonical receipt and three Arc Testnet confirmations.');

    return receipt.logs.flatMap(log => {
      if (log.removed || !equalHex(log.address, ARC_USDC) || !equalHex(log.transactionHash, hash) ||
          !equalHex(log.blockHash, block.hash) || log.blockNumber !== block.number ||
          !Number.isInteger(log.logIndex) || log.logIndex < 0 || log.logIndex > 2147483647) return [];
      let transfer;
      try {
        transfer = decodeEventLog({ abi: transferAbi, data: log.data, topics: log.topics, strict: true });
      } catch { return []; }
      const { from, to, value } = transfer.args;
      if (!addresses.has(to.toLowerCase()) || value <= 0n) return [];
      return [{ hash, index: log.logIndex, sender: from.toLowerCase(), recipient: to.toLowerCase(), amount: String(value),
        blockNumber: String(block.number), blockHash: block.hash.toLowerCase() }];
    });
  }

  async prepareAuthorization(intent) {
    try {
      await this.assertChain();
      if (await this.readBalance(intent.sender_address) < BigInt(intent.amount_atomic))
        throw paymentError(422, 'The sending wallet does not have enough test USDC.');
      const call = { account: intent.sender_address, to: ARC_USDC, data: transferData(intent), value: 0n };
      const [result, gas, gasPrice, anchor, nonce] = await Promise.all([
        this.client.call(call), this.client.estimateGas(call), this.client.getGasPrice(),
        this.client.getBlockNumber({ cacheTime: 0 }),
        this.client.getTransactionCount({ address: intent.sender_address, blockTag: 'pending' }),
      ]);
      if (result.data !== toHex(1n, { size: 32 })) throw paymentError(422, 'The testnet token did not confirm this transfer.');
      return { anchor: String(anchor), nonce: String(nonce), gasFee: String(gas * gasPrice) };
    } catch (error) {
      if (error.status) throw error;
      throw paymentError(503, 'Arc could not prepare this transfer. Check the testnet wallet balance and try again.');
    }
  }

  async previousBlockReorganized(intent) {
    if (!intent.block_hash) return false;
    const block = await this.client.getBlock({ blockNumber: BigInt(intent.block_number) });
    return Boolean(block.hash && !equalHex(block.hash, intent.block_hash));
  }

  async inspect(intent, hash) {
    await this.assertChain();
    let tx, receipt;
    try {
      tx = await this.client.getTransaction({ hash });
    } catch (error) {
      if (!missing(error)) throw error;
      return { outcome: await this.previousBlockReorganized(intent) ? 'reorg' : 'unknown' };
    }
    if (!equalHex(tx.hash, hash) || tx.chainId !== ARC_CHAIN_ID ||
        !equalHex(tx.from, intent.sender_address) || !equalHex(tx.to, ARC_USDC) ||
        tx.value !== 0n || !equalHex(tx.input, transferData(intent))) return { outcome: 'unrelated' };
    // An independently resubmitted tagged payment with a different nonce can move
    // money. Preserve that evidence for review, without settling the authorized nonce.
    if (BigInt(tx.nonce) !== BigInt(intent.transaction_nonce)) return { outcome: 'nonce_discrepancy' };
    try {
      receipt = await this.client.getTransactionReceipt({ hash });
    } catch (error) {
      if (!missing(error)) throw error;
      return { outcome: await this.previousBlockReorganized(intent) ? 'reorg' : 'pending' };
    }
    if (!equalHex(receipt.transactionHash, hash) || !equalHex(receipt.from, intent.sender_address) ||
        !equalHex(receipt.to, ARC_USDC) || !receipt.blockHash || receipt.blockNumber == null ||
        receipt.blockNumber <= BigInt(intent.anchor_block)) return { outcome: 'discrepancy' };
    const [block, tip] = await Promise.all([
      this.client.getBlock({ blockNumber: receipt.blockNumber }), this.client.getBlockNumber({ cacheTime: 0 }),
    ]);
    if (block.number !== receipt.blockNumber || !equalHex(block.hash, receipt.blockHash) ||
        !equalHex(tx.blockHash, receipt.blockHash) || tx.blockNumber !== receipt.blockNumber || tip < receipt.blockNumber) {
      return { outcome: 'reorg' };
    }
    const binding = { reference: hash, blockHash: receipt.blockHash.toLowerCase(), blockNumber: String(receipt.blockNumber),
      blockTimestamp: block.timestamp?.toString() };
    if (tip - receipt.blockNumber + 1n < CONFIRMATIONS) return { ...binding, outcome: 'pending' };
    if (receipt.status === 'reverted') return { ...binding, outcome: 'failed' };
    if (receipt.status !== 'success') return { ...binding, outcome: 'discrepancy' };
    const transfers = [];
    for (const log of receipt.logs) {
      if (!equalHex(log.address, ARC_USDC)) continue;
      try {
        const event = decodeEventLog({ abi: transferAbi, topics: log.topics, data: log.data, strict: true });
        if (event.eventName === 'Transfer') transfers.push({log,event});
      } catch { /* Other ERC-20 event types do not establish a transfer. */ }
    }
    const transfer = transfers[0];
    const matches = transfers.length === 1 && !transfer.log.removed && equalHex(transfer.log.transactionHash, hash) &&
      equalHex(transfer.log.blockHash, receipt.blockHash) && transfer.log.blockNumber === receipt.blockNumber &&
      equalHex(transfer.event.args.from, intent.sender_address) && equalHex(transfer.event.args.to, intent.recipient_address) &&
      transfer.event.args.value === BigInt(intent.amount_atomic);
    return { ...binding, outcome: matches ? 'settled' : 'discrepancy' };
  }

  // Recover a wallet broadcast even when the browser closed before reporting it.
  async discover(intent) {
    await this.assertChain();
    const tip = await this.client.getBlockNumber({ cacheTime: 0 });
    const first = BigInt(intent.anchor_block) + 1n;
    const fromBlock = BigInt(intent.scan_cursor ?? intent.anchor_block) + 1n;
    // Overlap the confirmation window on each pass to pick up a replacement block.
    const start = fromBlock - CONFIRMATIONS < first ? first : fromBlock - CONFIRMATIONS;
    if (start > tip) return { hashes: [], cursor: null };
    const toBlock = start + 499n < tip ? start + 499n : tip;
    const logs = await this.client.getLogs({ address: ARC_USDC, event: transferAbi[1],
      args: { from: intent.sender_address, to: intent.recipient_address }, fromBlock: start, toBlock, strict: true });
    const hashes = [...new Set(logs.filter(log => !log.removed && log.args.value === BigInt(intent.amount_atomic)).map(log => log.transactionHash))];
    const consumed = toBlock === tip && BigInt(await this.client.getTransactionCount({
      address:intent.sender_address, blockNumber:toBlock,
    })) > BigInt(intent.transaction_nonce);
    return { hashes, cursor: String(toBlock), consumed, caughtUp: toBlock === tip };
  }
}

export function paymentProviders(config, client) {
  const rpc = client ?? createPublicClient({ chain: arcTestnet,
    transport: http(config.arcRpcUrl || 'https://rpc.testnet.arc.io', { retryCount: 0, timeout: 4500 }) });
  return { mock: new MockPaymentProvider(), 'arc-testnet': new ArcTestnetPaymentProvider(rpc) };
}
