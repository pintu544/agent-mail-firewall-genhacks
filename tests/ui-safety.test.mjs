import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

test('untrusted email renders as text and the Block decision has no approval path', async () => {
  const source = await readFile(new URL('../app/page.js', import.meta.url), 'utf8');
  assert.doesNotMatch(source, /dangerouslySetInnerHTML/);
  assert.match(source, /\{selected\.body\}/);
  assert.match(source, /analysis\.decision !== 'Block'/);
  assert.match(source, /analysis\.decision !== 'Block' && !hasCriticalSignal/);
  assert.match(source, /action === 'approve' && \(analysis\.decision === 'Block' \|\| hasCriticalSignal\)/);
});

test('decision evidence, review queue state, metric caveat, and Hindi labels are visible in UI', async () => {
  const source = await readFile(new URL('../app/page.js', import.meta.url), 'utf8');
  assert.match(source, /signal\.points/);
  assert.match(source, /analysis\.rationaleId/);
  assert.match(source, /isPendingReview\(message, reviewStates\[message\.id\]\)/);
  assert.match(source, /filter === 'review' \? t\.needsReview : t\.all/);
  assert.match(source, /metricsCaveat/);
  assert.match(source, /if \(errors\.length\) errorRef\.current\?\.focus\(\)/);
  assert.match(source, /requestAnimationFrame\(\(\) => reviewRef\.current\?\.focus\(\)\)/);
  assert.match(source, /if \(notice\) noticeRef\.current\?\.focus\(\)/);
  assert.match(source, /- Rationale: \$\{message\.analysis\.rationale\}/);
  assert.match(source, /\+\$\{signal\.points\} points/);
  assert.match(source, /'credential-request': 'पासवर्ड/);
  assert.match(source, /'encoded-instruction': 'Encoded instruction override'/);
  assert.match(source, /'encoded-instruction': 'एन्कोड किए गए निर्देशों में हेरफेर'/);
  assert.match(source, /regression probes passed \(used for tuning\)/);
  assert.match(source, /invalid_json: 'JSON पेलोड अमान्य/);
  assert.match(source, /t\.actions\[action\]/);
});
