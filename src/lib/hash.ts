import { createHash } from 'node:crypto';

/** Hash curto e estável: as mesmas partes sempre geram o mesmo id. */
export function stableId(...parts: ReadonlyArray<string | number | undefined>): string {
  return createHash('sha256')
    .update(parts.map((part) => String(part ?? '')).join('\u0000'))
    .digest('hex')
    .slice(0, 16);
}
