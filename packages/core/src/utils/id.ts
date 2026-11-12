/**
 * Nanoid-based collision-resistant ID generator.
 * Logto uses 21-char nanoid IDs — we match that convention.
 */
import { customAlphabet } from 'nanoid';

// URL-safe Base64 alphabet, 21 chars → ~126 bits of entropy
const nanoid = customAlphabet(
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_',
  21,
);

export const generateId = (): string => nanoid();
