// Program output can echo keys. Anything that looks like one is replaced before it is saved or shown.
const PATTERNS = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)/g,
  /\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*/g,
  /(?<=:\/\/[^\s:/@]*:)[^\s@/]+(?=@)/g,
  /(?<=\b[\w-]*(?:password|passwd|secret|token|api[_-]?key)["']?\s*[:=]\s*["']?)[^\s"',;]{6,}/gi,
];
export function scrub(text) {
  let out = String(text ?? '').replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '');
  for (const p of PATTERNS) out = out.replace(p, '[hidden]');
  // Long runs mixing upper case, lower case and digits are keys far more often than words.
  return out.replace(/[A-Za-z0-9_+=-]{24,}/g, (s) => (/[a-z]/.test(s) && /[A-Z]/.test(s) && /\d.*\d/.test(s) ? '[hidden]' : s));
}
