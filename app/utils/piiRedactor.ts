export interface RedactionResult {
  redactedText: string;
  redactionCount: number;
  categoriesRedacted: string[];
}

/**
 * Redacts sensitive PII (OTPs, payment cards, phone numbers, email addresses,
 * UPI IDs, and 12-digit national IDs) prior to any external API call or log.
 */
export function redactPII(input: string): RedactionResult {
  if (!input) {
    return { redactedText: '', redactionCount: 0, categoriesRedacted: [] };
  }

  let redacted = input;
  let redactionCount = 0;
  const categories = new Set<string>();

  const replaceWithTag = (
    regex: RegExp,
    category: string,
    replacement: string | ((...args: string[]) => string),
  ): void => {
    redacted = redacted.replace(regex, (...args) => {
      redactionCount += 1;
      categories.add(category);
      if (typeof replacement === 'function') {
        return replacement(...(args as string[]));
      }
      return replacement;
    });
  };

  // 1. OTP / PIN numeric codes in contextual phrasing
  replaceWithTag(
    /\b((?:otp|pin|mpin|cvv|code|passcode)\s*(?:is|:|-)?\s*)(\d{4,8})\b/gi,
    'otp_pin',
    (_match, prefix) => `${prefix}[REDACTED_CODE]`,
  );

  // 2. Payment card numbers (13-19 digits with optional spaces/dashes)
  replaceWithTag(
    /\b(?:\d[ -]*?){13,19}\b/g,
    'card_number',
    '[REDACTED_CARD]',
  );

  // 3. Email addresses
  replaceWithTag(
    /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    'email',
    '[REDACTED_EMAIL]',
  );

  // 4. UPI IDs (e.g. name@okaxis, 9876543210@ybl, merchant@upi)
  replaceWithTag(
    /\b[A-Za-z0-9._-]{2,}@(?:upi|ybl|okaxis|okicici|okhdfcbank|oksbi|ibl|axl|paytm|apl|fbl)\b/gi,
    'upi_id',
    '[REDACTED_UPI]',
  );

  // 5. 12-digit national/Aadhaar-style numbers (xxxx xxxx xxxx or xxxxxxxxxxxx)
  replaceWithTag(
    /\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/g,
    'national_id',
    '[REDACTED_ID]',
  );

  // 6. Phone numbers (international or 10-digit Indian/US mobile numbers)
  replaceWithTag(
    /(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?)?\b[6-9]\d{9}\b|\+\d{1,3}[\s.-]?\d{6,12}\b/g,
    'phone_number',
    '[REDACTED_PHONE]',
  );

  // 7. Bank account numbers preceded by account cue
  replaceWithTag(
    /\b((?:a\/c|acct|account)\s*(?:no\.?|number|#|:)?\s*[x*]*)\d{6,18}\b/gi,
    'bank_account',
    (_match, prefix) => `${prefix}[REDACTED_ACCOUNT]`,
  );

  return {
    redactedText: redacted,
    redactionCount,
    categoriesRedacted: Array.from(categories),
  };
}
