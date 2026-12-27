/**
 * Valdevra Core Deterministic Digest Helper
 * Zero-dependency FNV-1a 64-bit expanded 64-hex-char digest shared across
 * pipeline, SBOM, workspace, and bundler without introducing circular imports.
 * Host verification routes separately emit cryptographic SHA-256 via node:crypto.
 */

export function deterministicDigest(input: string): string {
  const seeds = [
    0x811c9dc5, 0x9e3779b9, 0x85ebca6b, 0xc2b2ae35,
    0x27d4eb2f, 0x165667b1, 0xd3a2646c, 0xfd7046c5,
  ];
  return seeds
    .map((seed, idx) => {
      let h = seed >>> 0;
      for (let i = 0; i < input.length; i++) {
        h ^= input.charCodeAt(i) + idx * 17;
        h = Math.imul(h, 0x01000193) >>> 0;
      }
      return h.toString(16).padStart(8, '0');
    })
    .join('');
}
