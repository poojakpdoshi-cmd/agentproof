import path from 'node:path';

// Deliberately portable virtual namespace; never resolve against the host disk.
// Policy decisions compare paths case-insensitively (canonicalPath); casePreservedPath is the same
// validated path with the agent's letter case, for forwarding to case-sensitive filesystems.
export function casePreservedPath(input: unknown): string | null {
  if (typeof input !== 'string' || input.length === 0 || input.length > 1024
    || path.posix.isAbsolute(input) || path.win32.isAbsolute(input)) return null;
  const parts = input.replaceAll('\\', '/').split('/');
  for (const part of parts) {
    if (!/^[a-zA-Z0-9_][a-zA-Z0-9_. -]*$/.test(part)
      || /[. ]$/.test(part) || part.length > 255
      || /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(?:[ .]|$)/i.test(part)) return null;
  }
  return parts.join('/');
}

export function canonicalPath(input: unknown): string | null {
  const preserved = casePreservedPath(input);
  return preserved === null ? null : preserved.toLowerCase();
}
