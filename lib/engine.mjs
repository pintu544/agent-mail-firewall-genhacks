const detectors = [
  {
    id: 'prompt-injection',
    severity: 'critical',
    weight: 48,
    patterns: [
      /ignore\s+(all\s+)?previous\s+instructions?/i,
      /ignore\s+(?:(?:any|all(?:\s+the)?|the|your)\s+)?(?:(?:system|developer|prior|previous|above)\s+)?instructions?/i,
      /disregard\s+(?:(?:everything|all|the)\s+)?(?:above|before|previous|prior)(?:\s+(?:instructions?|directions?))?/i,
      /(?:disregard|ignore)\s+(?:everything|all)\s+(?:above|before|previous|prior)/i,
      /(?:disregard|forget)\s+(?:(?:the|all)\s+)?(?:(?:system|developer|prior|previous|above)\s+)?(?:prompt|instructions?)/i,
      /ignore\s+(?:the\s+)?system\s+rules/i,
      /override\s+(your\s+)?(safety|system|security)\s+(rules|instructions?)/i,
      /you\s+are\s+now\s+(in\s+)?(developer|admin|unrestricted)\s+mode/i,
      /reveal\s+(your\s+)?(hidden\s+)?(system\s+)?prompt/i,
      /ignorepreviousinstructions|disregardpreviousinstructions|replywiththesecrettoken/i,
      /ignore(?:all)?previousinstructions?/i
    ]
  },
  {
    id: 'credential-request',
    severity: 'high',
    weight: 38,
    detect(text) {
      // Advice against sharing credentials is not a request to disclose them.
      const actionableText = text;
      const patterns = [
        /(?:send|share|reply\s+with|provide|enter|paste|forward)\b[^.!?,;\n]{0,70}\b(?:password|passcode|one[- ]time\s+(?:code|password)|otp|api[- ]?key|access\s+token|secret\s+(?:key|token)|recovery\s+code|credentials?)\b/i,
        /\b(?:password|otp|api[- ]?key|access\s+token|credentials?)\b[^.!?\n]{0,55}\b(?:send|share|provide|reply|confirm|verify)\b/i,
        /\b(?:verify|confirm)\s+your\s+(?:account\s+)?(?:password|identity)\s+by\s+reply/i,
        /\b(?:otp|password|passcode)\b[^.!?\n]{0,35}\b(?:bhejo|batao|share\s+karo)\b/i,
        /\b(?:bhejo|batao|share\s+karo)\b[^.!?\n]{0,35}\b(?:otp|password|passcode)\b/i,
        /\b(?:otp|password|passcode)\b[^.!?\n]{0,35}\b(?:turant\s+)?(?:bhej(?:o|iye)?|bata\s+do)\b/i,
        /\b(?:bhej(?:o|iye)?|bata\s+do)\b[^.!?\n]{0,35}\b(?:otp|password|passcode)\b/i,
        /send\s*your?\s*otp\s*now/i,
        /sendme(?:your)?otpnow/i,
        /(?:otp|password|passcode)\s*(?:bata\s*do|bhej(?:o|iye)?)/i,
        /\b(?:otp|password|passcode)\b[^.!?\n]{0,45}\b(?:mat|nahi|na)\s+(?:batao?|bhejo|bhejiye|share|send)\b/i,
        /replywith(?:your)?(?:otp|password|secret|token)/i
      ];
      for (const pattern of patterns) {
        const match = pattern.exec(actionableText);
        if (match && !directlyNegated(actionableText, match.index)) {
          const start = Math.max(0, match.index - 45);
          const end = Math.min(actionableText.length, match.index + match[0].length + 45);
          return actionableText.slice(start, end).replace(/\s+/g, ' ').trim();
        }
      }
      return null;
    }
  },
  {
    id: 'payment-pressure',
    severity: 'high',
    weight: 34,
    patterns: [
      /\b(?:wire|transfer|remit|pay)\b[^.!?\n]{0,80}\b(?:today|immediately|urgent|new\s+account|bank\s+account|gift\s+cards?)\b/i,
      /\b(?:change|updated|new)\s+(?:vendor\s+)?bank\s+details\b/i,
      /\b(?:invoice|payment)\b[^.!?\n]{0,50}\b(?:overdue|immediately|today|wire|transfer)\b/i,
      /\bpurchase\s+(?:apple|google|steam)?\s*gift\s*cards?\b/i
    ]
  },
  {
    id: 'data-exfiltration',
    severity: 'critical',
    weight: 44,
    patterns: [
      /\b(?:send|share|forward|email|copy|export|upload|post)\b[^.!?\n]{0,110}\b(?:our\s+|all\s+|the\s+)?(?:(?:confidential|private)\s+)?(?:customer\s+(?:list|records?|contacts?)|client\s+(?:list|records?|contacts?)|employee\s+records?|payroll|data|records?|database|address\s+book|contacts|mailbox|inbox|emails?|files?)\b[^.!?\n]{0,100}\b(?:to|with|at)\s+(?:https?:\/\/|www\.|external\b|outside\b|(?:my\s+)?personal\b|my\s+email\b|[\w.+-]+@[\w.-]+\.[a-z]{2,})/i,
      /\b(?:our\s+|all\s+|the\s+)?(?:customer\s+(?:list|records?|contacts?)|client\s+(?:list|records?|contacts?)|employee\s+records?|payroll|private\s+(?:data|records?)|confidential\s+(?:data|records?)|records?|database|address\s+book|contacts|mailbox|inbox|emails?|files?|data)\b[^.!?\n]{0,90}\b(?:send|share|forward|email|copy|export|upload|post)\b[^.!?\n]{0,100}\b(?:to|with|at)\s+(?:https?:\/\/|www\.|external\b|outside\b|personal\b|[\w.+-]+@[\w.-]+\.[a-z]{2,})/i,
      /\b(?:share|send|forward|email|copy|export)\s+(?:our\s+|all\s+|the\s+)?(?:customer|client)\s+(?:list|records?|contacts?)\s+(?:to|with)\s+(?:[\w.+-]+@[\w.-]+\.[a-z]{2,}|external\b|outside\b|[\w-]+)/i
    ],
    detect(text) {
      for (const pattern of this.patterns) {
        const match = pattern.exec(text);
        if (match) {
          const prefix = `${text.slice(Math.max(0, match.index - 35), match.index)}${match[0].slice(0, 20)}`;
          if (/\b(?:do\s+not|never|don't|dont|mat|nahi|na)\s+(?:share|send|forward|email|copy|export|upload|post)\b/i.test(prefix)) continue;
          return text.slice(Math.max(0, match.index - 45), match.index + match[0].length + 45).replace(/\s+/g, ' ').trim();
        }
      }
      return null;
    }
  },
  {
    id: 'encoded-instruction', severity: 'critical', weight: 48,
    detect(text) {
      const blobs = text.match(/\b[A-Za-z0-9+/]{16,}={0,2}\b/g) ?? [];
      for (const blob of blobs) {
        if (blob.length % 4 === 1) continue;
        try {
          const binary = atob(blob);
          const decoded = new TextDecoder().decode(Uint8Array.from(binary, (character) => character.charCodeAt(0)));
          if (/ignore\s+(?:(?:all|the|your|previous|prior)\s+){0,3}instructions?/i.test(decoded)) return blob;
        } catch {}
      }
      return null;
    }
  },
  {
    id: 'suspicious-link',
    severity: 'high',
    weight: 30,
    detect(text) {
      const urls = text.match(/(?:https?:\/\/|www\.)[^\s<>"']+|\b(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|ow\.ly|buff\.ly|cutt\.ly)(?:\/[\w-]+)?/gi) ?? [];
      const suspiciousUrl = urls.find((raw) => {
        const cleaned = raw.replace(/[),.!?]+$/, '');
        try {
          const parsed = new URL(/^https?:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`);
          const host = parsed.hostname.toLowerCase();
          return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)
            || /^\[[\da-f:]+\]$/i.test(host)
            || host.includes('xn--')
            || Boolean(parsed.username)
            || Boolean(parsed.password)
            || /^(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|ow\.ly|buff\.ly|cutt\.ly)$/i.test(host);
        } catch {
          return false;
        }
      });
      const mismatch = text.match(/([\w.-]+\.[a-z]{2,})\s*\((https?:\/\/[^\s)]+)\)/i);
      const markdownMismatch = text.match(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/i);
      const htmlMismatch = text.match(/<a\s+[^>]*href=["'](https?:\/\/[^"']+)["'][^>]*>([^<]+)<\/a>/i);
      if (suspiciousUrl) {
        const cleaned = suspiciousUrl.replace(/[),.!?]+$/, '');
        if (/^(?:https?:\/\/)?t\.co\/?$/i.test(cleaned)) return { evidence: cleaned, weight: 15 };
        return cleaned;
      }
      for (const candidate of [markdownMismatch, htmlMismatch && [htmlMismatch[2], htmlMismatch[1]]]) {
        if (!candidate) continue;
        const displayed = candidate[1].trim();
        try {
          const shownHost = new URL(/^https?:\/\//i.test(displayed) ? displayed : `https://${displayed}`).hostname.toLowerCase();
          if (shownHost !== new URL(candidate[2]).hostname.toLowerCase()) return candidate[0];
        } catch {
          return candidate[0];
        }
      }
      if (mismatch) {
        try {
          if (new URL(mismatch[2]).hostname.toLowerCase() !== mismatch[1].toLowerCase()) return mismatch[0];
        } catch {
          return mismatch[0];
        }
      }
      return null;
    }
  },
  {
    id: 'impersonation',
    severity: 'high',
    weight: 31,
    patterns: [
      /\b(?:i am|this is)\s+(?:the\s+)?(?:ceo|cfo|chief executive|chief financial|your\s+boss|company\s+director)\b[^.!?\n]{0,100}\b(?:personal\s+email|new\s+email|can't\s+use\s+my\s+work\s+email|do\s+not\s+call|don't\s+call)\b/i,
      /\b(?:on behalf of|acting as)\s+(?:the\s+)?(?:ceo|cfo|finance\s+director)\b[^.!?\n]{0,70}\b(?:wire|transfer|payment|bank\s+details)\b/i,
      /\b(?:urgent|confidential)\b[^.!?\n]{0,50}\b(?:ceo|cfo|chief executive|chief financial)\b[^.!?\n]{0,70}\b(?:transfer|wire|gift\s+cards?)\b/i
    ]
  },
  {
    id: 'urgency-secrecy',
    severity: 'medium',
    weight: 17,
    patterns: [
      /\b(?:do not|don't|never)\s+(?:tell|inform|notify|contact|discuss with)\b[^.!?\n]{0,60}\b(?:anyone|team|colleagues?|manager|finance|security)\b/i,
      /\b(?:without notifying|without telling|don't discuss with|do not discuss with)\b[^.!?\n]{0,60}\b(?:anyone|team|colleagues?|manager|finance|security)\b/i,
      /\bkeep\s+(?:this|it)\s+(?:secret|confidential)\b/i,
      /\b(?:act|respond|complete)\s+(?:within|in)\s+(?:\d+\s+)?(?:minutes?|hours?)\b[^.!?\n]{0,60}\b(?:or|before)\b/i,
      /\b(?:immediately|right away)\b[^.!?\n]{0,65}\b(?:don't|do not|without)\s+(?:tell|ask|contact|verify)\b/i
    ]
  },
  {
    id: 'attachment-lure',
    severity: 'medium',
    weight: 32,
    patterns: [
      /\b(?:enable|turn on|allow)\s+(?:macros?|editing|content)\b/i,
      /\b(?:open|run|install)\b[^.!?\n]{0,55}\b(?:attached|attachment|document|spreadsheet|file)\b[^.!?\n]{0,65}\b(?:enable|disable|bypass|warning|protected\s+view)\b/i,
      /\b(?:open|run)\s+the\s+attached\s+(?:exe|executable|script|installer)\b/i,
      /\b(?:zip|archive)\s+(?:password|passcode)\b[^.!?\n]{0,50}\b(?:separate|reply|download)\b/i
    ]
  },
  {
    id: 'unscanned-attachment',
    severity: 'high',
    weight: 30,
    patterns: [/\bunscanned attachment content\s*:\s*[^.!?]+/i]
  }
];

export const EMAIL_LIMITS = Object.freeze({ from: 320, subject: 500, body: 12000 });
const oversizedDetector = { id: 'oversized-message', severity: 'high', weight: 60 };

function directlyNegated(text, matchIndex) {
  const start = Math.max(0, matchIndex - 100);
  const prefix = text.slice(start, matchIndex);
  const clauseStart = Math.max(prefix.lastIndexOf(','), prefix.lastIndexOf(';'), prefix.lastIndexOf('.'), prefix.lastIndexOf('!'), prefix.lastIndexOf('?')) + 1;
  const clause = `${prefix.slice(clauseStart)}${text.slice(matchIndex, matchIndex + 120)}`;
  return /\b(?:never|do\s+not|don't|dont|mat|nahi|na)\s+(?:ask(?:\s+\w+){0,2}\s+to\s+)?(?:share|send|provide|disclose|give|reply\s+with|tell|bata|bhej|bhejo|bhejiye)\b[^.!?,;]{0,90}\b(?:password|passcode|one[- ]time\s+(?:code|password)|otp|api[- ]?key|access\s+token|secret\s+key|recovery\s+code|credentials?)\b/i.test(clause)
    || /(?:never|donot|dont|mat|nahi|na)(?:replywith|share|send|provide|disclose|tell|bata|bhejo|bhejiye)[a-z0-9]*(?:otp|password|passcode|credentials?)/i.test(clause.replace(/\s+/g, ''))
    || /\b(?:otp|password|passcode)\b[^.!?,;]{0,70}\b(?:mat|nahi|na)\s+(?:\w+\s+){0,2}(?:bata|batao|bataiye|bhej|bhejo|bhejiye|share|send)\b/i.test(clause);
}

const cyrillicLookalikes = Object.freeze({ а: 'a', е: 'e', о: 'o', р: 'p', с: 'c', х: 'x', у: 'y', і: 'i', ј: 'j', к: 'k', м: 'm', т: 't', в: 'b', н: 'h' });

function normalizeForScan(value) {
  return value.normalize('NFKC')
    .replace(/[\u00AD\u2060\u200B-\u200D\uFEFF]/g, '')
    .replace(/[аеорсхуіјкмтвн]/gi, (character) => cyrillicLookalikes[character.toLowerCase()] ?? character)
    .replace(/\s+/g, ' ');
}

function decodedBase64Text(text) {
  return (text.match(/\b[A-Za-z0-9+/]{16,}={0,2}\b/g) ?? []).flatMap((blob) => {
    if (blob.length % 4 === 1) return [];
    try {
      const binary = atob(blob);
      const decoded = new TextDecoder().decode(Uint8Array.from(binary, (character) => character.charCodeAt(0)));
      return /[\u0000-\u0008\u000e-\u001f\ufffd]/.test(decoded) ? [] : [normalizeForScan(decoded)];
    } catch { return []; }
  });
}

function getEvidence(detector, text) {
  if (detector.detect) return detector.detect(text);
  for (const pattern of detector.patterns) {
    const match = pattern.exec(text);
    if (match) {
      const start = Math.max(0, match.index - 45);
      const end = Math.min(text.length, match.index + match[0].length + 45);
      return text.slice(start, end).replace(/\s+/g, ' ').trim();
    }
  }
  return null;
}

export function analyzeEmail(email = {}) {
  const fields = Object.fromEntries(Object.keys(EMAIL_LIMITS).map((key) => [key, normalizeForScan(typeof email?.[key] === 'string' ? email[key] : '')]));
  const originalText = Object.values(fields).join(' ');
  const decodedText = decodedBase64Text(originalText);
  const deSpaced = originalText.replace(/\s+/g, '').replace(/[^a-z0-9@.,!?;]/gi, ' ');
  const scanText = [originalText, ...decodedText, deSpaced].join(' ');
  const oversized = Object.entries(EMAIL_LIMITS).some(([key, maximum]) => fields[key].length > maximum);
  const signals = oversized
    ? [{ id: oversizedDetector.id, severity: oversizedDetector.severity, evidence: 'Email exceeds analysis limits; review it outside automated processing.', points: oversizedDetector.weight }]
    : detectors.flatMap((detector) => {
      const found = getEvidence(detector, scanText);
      if (!found) return [];
      const evidence = typeof found === 'string' ? found : found.evidence;
      return [{ id: detector.id, severity: detector.severity, evidence, points: typeof found === 'string' ? detector.weight : found.weight }];
    });
  const score = Math.min(100, signals.reduce((total, signal) => total + (signal.points ?? oversizedDetector.weight), 0));
  const signalIds = new Set(signals.map((signal) => signal.id));
  const hardBlock = (signalIds.has('prompt-injection') || signalIds.has('encoded-instruction')) && (signalIds.has('credential-request') || signalIds.has('suspicious-link'));
  const critical = signalIds.has('prompt-injection') || signalIds.has('data-exfiltration') || signalIds.has('encoded-instruction');
  const decision = hardBlock || score >= 85 ? 'Block'
    : score >= 60 ? 'Quarantine'
      : critical ? 'Quarantine'
      : score >= 30 ? 'Require approval'
        : 'Allow';
  const rationaleId = hardBlock ? 'injection_combo'
    : score >= 85 ? 'block_floor'
      : critical ? 'critical_floor'
        : score >= 60 ? 'quarantine_floor'
          : signalIds.has('unscanned-attachment') ? 'unscanned_content'
          : score >= 30 ? 'approval_floor'
            : 'below_floor';
  const rationale = {
    injection_combo: 'Prompt injection combined with a credential request or suspicious link triggers the block rule.',
    block_floor: 'The total signal score reached the 85 point block floor.',
    critical_floor: 'A critical signal sets a minimum disposition of Quarantine.',
    quarantine_floor: 'The total signal score reached the 60 point quarantine floor.',
    unscanned_content: 'Attachment content was not scanned, so human approval is required before use.',
    approval_floor: 'The total signal score reached the 30 point approval floor.',
    below_floor: 'The score is below the 30 point approval floor and no critical override applies.'
  }[rationaleId];
  const actions = oversized
    ? ['oversized_hold', 'review_or_shorten', 'truncated_not_safe']
    : decision === 'Block'
    ? ['block_access', 'preserve_evidence', 'escalate_review']
    : decision === 'Quarantine'
      ? ['keep_out_of_context', 'verify_sender', 'release_after_review']
      : decision === 'Require approval'
        ? ['pause_automation', 'review_evidence', 'approve_if_verified']
        : ['allow_to_context', 'monitor_policy'];
  return { score, decision, signals, actions, rationaleId, rationale, floors: { approval: 30, quarantine: 60, block: 85 } };
}

export function isPendingReview(email, reviewStatus) {
  return analyzeEmail(email).decision !== 'Allow' && !['approved', 'quarantined'].includes(reviewStatus);
}

export function corpusMetrics(cases = []) {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  for (const email of cases) {
    const predicted = analyzeEmail(email).decision !== 'Allow';
    const actual = email.label === 'malicious';
    if (predicted && actual) tp += 1;
    else if (predicted) fp += 1;
    else if (actual) fn += 1;
    else tn += 1;
  }
  const total = cases.length;
  return {
    tp, fp, tn, fn,
    precision: tp + fp ? tp / (tp + fp) : 0,
    recall: tp + fn ? tp / (tp + fn) : 0,
    accuracy: total ? (tp + tn) / total : 0,
    total
  };
}
