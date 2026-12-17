import { encodeFunctionData, hashTypedData, isAddress, zeroAddress } from 'viem';
import { ERC20_ABI } from '../dist/engine/abis.js';

// Consumes a normalized Holdfast mandate. Does not authorize or sign.
export function compilePayment(task, context, amount) {
  const { wallet, asset, operator, revoker, now, chainId, nonce, agentId } = context;
  const fail = (reason) => ({ executable: false, unsupported: [reason] });
  if (
    !task ||
    !Array.isArray(task.actions) ||
    !Number.isSafeInteger(now) ||
    !Number.isSafeInteger(task.createdAt) ||
    !Number.isSafeInteger(task.expiresAt)
  )
    return fail('invalid normalized mandate');
  const [pay] = task.actions;
  if (
    task.agentId !== agentId ||
    task.actions.length !== 1 ||
    pay?.type !== 'pay' ||
    task.maxUses !== 1 ||
    task.maxUsd !== null
  )
    return fail('requires one payment, one use and no USD cap');
  if (
    Object.keys(pay).sort().join(',') !== 'max,to,token,type' ||
    Object.keys(task).some(
      (k) =>
        ![
          'id',
          'task',
          'agentId',
          'maxUses',
          'maxUsd',
          'createdAt',
          'expiresAt',
          'issuedBy',
          'source',
          'actions',
        ].includes(k),
    )
  )
    return fail('unknown normalized constraint');
  if (
    ![wallet, asset, pay.to, operator, revoker].every((a) => isAddress(a) && a !== zeroAddress) ||
    operator.toLowerCase() === revoker.toLowerCase() ||
    pay.token !== asset.toLowerCase() ||
    typeof pay.max !== 'bigint' ||
    typeof amount !== 'bigint' ||
    amount <= 0n ||
    amount > pay.max
  )
    return fail('scope or amount');
  const deadline = Math.floor(task.expiresAt / 1000);
  if (
    chainId !== 31337 ||
    nonce !== 1n ||
    !Number.isSafeInteger(deadline) ||
    now < task.createdAt ||
    now >= deadline * 1000
  )
    return fail('local fixture or validity interval');
  const data = encodeFunctionData({ abi: ERC20_ABI, functionName: 'transfer', args: [pay.to, amount] });
  const message = {
    to: asset,
    value: 0n,
    data,
    operation: 0,
    safeTxGas: 0n,
    baseGas: 0n,
    gasPrice: 0n,
    gasToken: zeroAddress,
    refundReceiver: zeroAddress,
    nonce,
  };
  const digest = hashTypedData({
    domain: { chainId, verifyingContract: wallet },
    primaryType: 'SafeTx',
    types: {
      SafeTx: [
        { name: 'to', type: 'address' },
        { name: 'value', type: 'uint256' },
        { name: 'data', type: 'bytes' },
        { name: 'operation', type: 'uint8' },
        { name: 'safeTxGas', type: 'uint256' },
        { name: 'baseGas', type: 'uint256' },
        { name: 'gasPrice', type: 'uint256' },
        { name: 'gasToken', type: 'address' },
        { name: 'refundReceiver', type: 'address' },
        { name: 'nonce', type: 'uint256' },
      ],
    },
    message,
  });
  return {
    executable: false,
    message,
    digest,
    constructorArgs: [wallet, digest, operator, revoker, BigInt(deadline)],
    coverage: {
      target: 'Safe 1.4.1 owner transaction with PaymentGuard',
      taskId: task.id,
      exact: [
        'chain',
        'wallet',
        'token',
        'recipient',
        'operator',
        'one use via nonce',
        'revocation once mined',
        'CALL',
        'zero value and refund',
      ],
      conservative: ['fixed amount within maximum', 'expiry rounded down to seconds'],
      external: [
        'owner confirmation of installed digest and deadline',
        'agent and wallet mapping',
        'task authenticity and availability',
        'policy checks',
        'USD budget',
        'revocation transaction inclusion',
        'token semantics',
        'no enabled modules',
      ],
      unsupported: ['general approvals', 'cross-wallet replay accounting', 'recovery', 'module transactions'],
    },
  };
}
