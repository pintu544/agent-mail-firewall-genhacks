import { EMAIL_LIMITS } from './engine.mjs';

export const MAX_PAYLOAD_LENGTH = 14000;

function normalizeMessage(candidate) {
  if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) return null;
  const html = candidate.html ?? candidate.textHtml ?? candidate['text/html'] ?? '';
  const attachments = Array.isArray(candidate.attachments) ? candidate.attachments : [];
  const attachmentNames = attachments
    .map((item) => typeof item === 'string' ? item : item?.filename ?? item?.fileName ?? item?.name)
    .filter((name) => typeof name === 'string' && name.trim());
  const unscannedAttachmentNames = attachments.flatMap((item, index) => {
    if (!item || typeof item !== 'object' || !['content', 'data', 'base64', 'bytes', 'contentBytes'].some((key) => item[key] != null)) return [];
    const name = item.filename ?? item.fileName ?? item.name ?? `attachment ${index + 1}`;
    return [name];
  });
  const body = candidate.body ?? candidate.text ?? candidate.textBody ?? '';
  const combinedBody = [
    typeof body === 'string' && body.trim() ? body.trim() : '',
    typeof html === 'string' && html.trim() ? `HTML content:\n${stripHtml(html)}` : '',
    attachmentNames.length ? `Attachment names:\n${attachmentNames.join('\n')}` : '',
    unscannedAttachmentNames.length ? `Unscanned attachment content:\n${unscannedAttachmentNames.join('\n')}` : ''
  ].filter(Boolean).join('\n\n');
  const values = {
    from: candidate.from ?? candidate.sender ?? candidate.fromAddress,
    subject: candidate.subject ?? candidate.title,
    body: combinedBody
  };
  if (values.from && typeof values.from === 'object' && !Array.isArray(values.from)) {
    const { address = '', name = '' } = values.from;
    values.from = typeof address === 'string' && typeof name === 'string' ? (name ? `${name} <${address}>` : address) : values.from;
  }
  if (Object.values(values).some((value) => typeof value !== 'string' || !value.trim())) return null;
  return Object.fromEntries(Object.entries(values).map(([key, value]) => [key, value.trim()]));
}

function stripHtml(html) {
  return html
    .replace(/<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, '[$2]($1)')
    .replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/gi, ' ')
    .replace(/<\/(?:p|div|br|li|tr|h[1-6])\s*>/gi, '\n')
    .replace(/<[^>]*>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

function limitErrors(message) {
  return Object.entries(EMAIL_LIMITS)
    .filter(([key, maximum]) => message[key].length > maximum)
    .map(([key]) => `${key}_too_long`);
}

export function parseEmailInput({ from = '', subject = '', body = '', payload = '' } = {}) {
  if (typeof payload !== 'string' || typeof from !== 'string' || typeof subject !== 'string' || typeof body !== 'string') {
    return { email: null, errors: ['invalid_field_type'] };
  }
  if (payload.trim()) {
    if ([from, subject, body].some((value) => value.trim())) return { email: null, errors: ['mixed_input_modes'] };
    if (payload.length > MAX_PAYLOAD_LENGTH) {
      return { email: null, errors: ['payload_too_long'] };
    }
    let parsed;
    try {
      parsed = JSON.parse(payload);
    } catch {
      return { email: null, errors: ['invalid_json'] };
    }
    const candidate = parsed?.email ?? parsed?.message ?? parsed?.payload?.email ?? parsed?.payload ?? parsed;
    const email = normalizeMessage(candidate);
    if (!email) return { email: null, errors: ['missing_required_fields'] };
    const errors = limitErrors(email);
    return errors.length ? { email: null, errors } : { email, errors: [] };
  }
  const email = { from: from.trim(), subject: subject.trim(), body: body.trim() };
  const errors = ['from', 'subject', 'body']
    .filter((key) => !email[key])
    .map((key) => `${key}_required`);
  errors.push(...limitErrors(email));
  return errors.length ? { email: null, errors } : { email, errors: [] };
}
