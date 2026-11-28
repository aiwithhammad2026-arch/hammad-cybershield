export function sanitizeReturnTo(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  // Only allow same-origin internal paths like "/dashboard" or "/scans/1?tab=x".
  // Reject protocol-relative URLs, absolute URLs, backslashes, and control chars.
  if (!trimmed.startsWith('/') || trimmed.startsWith('//')) return null;
  if (trimmed.includes('\\')) return null;
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code < 32 || code === 127) return null;
  }
  try {
    const url = new URL(trimmed, 'https://cybershield.local');
    if (url.origin !== 'https://cybershield.local') return null;
    const path = `${url.pathname}${url.search}${url.hash}`;
    if (!path.startsWith('/') || path.startsWith('//') || path.includes('\\')) return null;
    return path;
  } catch {
    return null;
  }
}
