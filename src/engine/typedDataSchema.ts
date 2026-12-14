/**
 * EIP-712 payloads carry their own schema (`types`), and the signer hashes ONLY what that schema
 * declares. If the policy reads a field the schema doesn't declare (a decoy), it checks something
 * that is never signed. This validator makes the values the policy reads identical to the values
 * that get signed.
 */

interface Field {
  name: string;
  type: string;
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const MAX_DEPTH = 8;
const ARRAY_SUFFIX = /\[(\d*)\]$/;

/**
 * Returns a reason string if the payload is inconsistent with its declared types, else null.
 * When the primary type isn't declared at all the payload cannot be signed by a standard signer,
 * so it is left to the caller's field-level checks (returns null).
 */
export function validateTypedDataSchema(data: {
  types: Record<string, unknown>;
  primaryType: string;
  domain: Record<string, unknown>;
  message: Record<string, unknown>;
}): string | null {
  const structs = new Map<string, Field[]>();
  for (const [name, fields] of Object.entries(data.types)) {
    if (!Array.isArray(fields) || !fields.every((f) => isRecord(f) && typeof f.name === 'string' && typeof f.type === 'string')) {
      return `types.${name} is not a list of { name, type }`;
    }
    const names = fields.map((f) => (f as unknown as Field).name);
    if (new Set(names).size !== names.length) return `types.${name} declares a field twice`;
    structs.set(name, fields as unknown as Field[]);
  }

  const primary = structs.get(data.primaryType);
  if (!primary) return null;

  // Signers that hash the domain through types.EIP712Domain silently drop undeclared domain fields,
  // which would make the signature valid on any chain / for any contract.
  const domainType = structs.get('EIP712Domain');
  if (!domainType) return 'types.EIP712Domain is missing, so chainId and verifyingContract might not be signed';
  const chainIdField = domainType.find((f) => f.name === 'chainId');
  const contractField = domainType.find((f) => f.name === 'verifyingContract');
  if (chainIdField?.type !== 'uint256' || contractField?.type !== 'address') {
    return 'EIP712Domain must declare chainId (uint256) and verifyingContract (address)';
  }

  const checkValue = (value: unknown, type: string, path: string, depth: number): string | null => {
    if (depth > MAX_DEPTH) return `${path} is nested too deeply`;
    const array = ARRAY_SUFFIX.exec(type);
    if (array) {
      if (!Array.isArray(value)) return `${path} must be an array`;
      if (array[1] !== '' && value.length !== Number(array[1])) return `${path} must have ${array[1]} items`;
      const inner = type.slice(0, array.index);
      for (let i = 0; i < value.length; i++) {
        const err = checkValue(value[i], inner, `${path}[${i}]`, depth + 1);
        if (err) return err;
      }
      return null;
    }
    const struct = structs.get(type);
    return struct ? checkStruct(value, struct, path, depth + 1) : null;
  };

  const checkStruct = (value: unknown, fields: Field[], path: string, depth: number): string | null => {
    if (!isRecord(value)) return `${path} must be an object`;
    const declared = new Set(fields.map((f) => f.name));
    for (const key of Object.keys(value)) {
      if (!declared.has(key)) return `${path}.${key} is not declared in its type`;
    }
    for (const f of fields) {
      if (!(f.name in value)) return `${path}.${f.name} is missing`;
      const err = checkValue(value[f.name], f.type, `${path}.${f.name}`, depth);
      if (err) return err;
    }
    return null;
  };

  const canonical = CANONICAL[data.primaryType];
  if (canonical) {
    const declared = primary.map((f) => `${f.type} ${f.name}`).join(',');
    if (!canonical.includes(declared)) {
      return `${data.primaryType} must use its standard layout (${canonical.map((c) => `${data.primaryType}(${c})`).join(' or ')}); this one declares (${declared})`;
    }
  }

  return checkStruct(data.domain, domainType, 'domain', 0) ?? checkStruct(data.message, primary, 'message', 0);
}

/**
 * The only layouts a token accepts for these, field for field. A token hashes its own fixed type
 * string, so any other layout is either worthless or meant for some other contract; either way it
 * isn't signed.
 */
const CANONICAL: Readonly<Record<string, readonly string[]>> = {
  TransferWithAuthorization: ['address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce'],
  ReceiveWithAuthorization: ['address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce'],
  CancelAuthorization: ['address authorizer,bytes32 nonce'],
  Permit: [
    'address owner,address spender,uint256 value,uint256 nonce,uint256 deadline', // EIP-2612
    'address holder,address spender,uint256 nonce,uint256 expiry,bool allowed', // DAI
  ],
};
