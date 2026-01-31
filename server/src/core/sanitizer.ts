/**
 * Input sanitization for security
 * Prevents prompt injection and XSS attacks
 */

const MAX_IOC_LENGTH = 2048;
const MAX_TEXT_LENGTH = 10000;

/**
 * Sanitize an IOC value for safe processing
 */
export function sanitizeIOC(ioc: string): string {
  return ioc
    .trim()
    .slice(0, MAX_IOC_LENGTH)
    // Remove null bytes
    .replace(/\0/g, '')
    // Remove control characters except newlines
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
}

/**
 * Sanitize text before sending to LLM to prevent prompt injection
 */
export function sanitizeForLLM(text: string): string {
  return text
    // Truncate to prevent context overflow
    .slice(0, MAX_TEXT_LENGTH)
    // Escape code block markers
    .replace(/```/g, '\\`\\`\\`')
    // Strip HTML tags
    .replace(/<\/?[a-z][^>]*>/gi, '')
    // Remove common instruction injection patterns
    .replace(/\[INST\]|\[\/INST\]/gi, '')
    .replace(/<<SYS>>|<<\/SYS>>/gi, '')
    .replace(/Human:|Assistant:/gi, '')
    // Remove null bytes and control chars
    .replace(/\0/g, '')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
}

/**
 * Sanitize text for safe HTML display (XSS prevention)
 */
export function sanitizeForDisplay(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

/**
 * Defang a URL/domain for safe display (won't be clickable)
 */
export function defangIndicator(indicator: string): string {
  return indicator
    .replace(/\./g, '[.]')
    .replace(/http:/gi, 'hxxp:')
    .replace(/https:/gi, 'hxxps:')
    .replace(/:\/\//g, '[://]');
}

/**
 * Re-fang a defanged indicator back to original form
 */
export function refangIndicator(indicator: string): string {
  return indicator
    .replace(/\[\.\]/g, '.')
    .replace(/hxxp:/gi, 'http:')
    .replace(/hxxps:/gi, 'https:')
    .replace(/\[:\/\/\]/g, '://');
}

/**
 * Validate that a URL points to an allowed domain (for SSRF prevention)
 */
export function isAllowedDomain(url: string, allowlist: string[]): boolean {
  try {
    const parsed = new URL(url);
    return allowlist.some(
      (allowed) =>
        parsed.hostname === allowed ||
        parsed.hostname.endsWith(`.${allowed}`)
    );
  } catch {
    return false;
  }
}

/**
 * Sanitize API key format (basic validation)
 */
export function sanitizeApiKey(key: string): string {
  // Remove whitespace and limit length
  return key.trim().slice(0, 256);
}
