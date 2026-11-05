// Dotted numeric version helpers. Anything after the numeric prefix
// ("-beta", "+build", "p1") is ignored, which is all the inventory needs.

const numericParts = (version) =>
  String(version).match(/^\d+(\.\d+)*/)?.[0].split('.').map(Number) ?? [];

export function compareVersions(a, b) {
  const pa = numericParts(a);
  const pb = numericParts(b);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff) return Math.sign(diff);
  }
  return 0;
}

export const maxVersion = (versions) =>
  versions.reduce((best, v) => (best === null || compareVersions(v, best) > 0 ? v : best), null);
