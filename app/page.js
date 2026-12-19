'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import { corpus } from '../lib/corpus.mjs';
import { analyzeEmail, corpusMetrics, EMAIL_LIMITS, isPendingReview } from '../lib/engine.mjs';
import { regressionProbeMetrics, regressionProbes } from '../lib/regression-probes.mjs';
import { MAX_PAYLOAD_LENGTH, parseEmailInput } from '../lib/import.mjs';

const copy = {
  en: {
    title: 'Agent Mail Firewall', subtitle: 'Review the message before an agent acts.',
    synthetic: 'Synthetic inbox', deterministic: 'Deterministic rules', noIntegration: 'No live Agentboxd integration',
    metrics: 'Synthetic corpus metrics', queue: 'Inbox queue', all: 'All messages', needsReview: 'Needs review',
    selected: 'Selected message', sender: 'From', subject: 'Subject', body: 'Message body',
    decision: 'Policy decision', signals: 'Detected evidence', noSignals: 'No risk signals matched these rules.',
    score: 'Risk score', safeActions: 'Safe next actions', approve: 'Approve once', keep: 'Keep quarantined',
    status: 'Review status', pending: 'Pending review', approved: 'Approved once', quarantined: 'Kept quarantined',
    importTitle: 'Analyze an email', importHint: 'Paste fields or an Agentboxd-shaped JSON payload. Analysis stays in this browser.',
    fromPlaceholder: 'sender@example.com', subjectPlaceholder: 'Email subject', bodyPlaceholder: 'Paste the plain-text email body',
    jsonLabel: 'JSON payload (optional)', jsonPlaceholder: '{ "email": { "from": "...", "subject": "...", "body": "..." } }',
    analyze: 'Analyze email', validation: 'Check the email fields or JSON payload and try again.',
    export: 'Export report', json: 'Download JSON', markdown: 'Download Markdown', audit: 'Audit log',
    noAudit: 'No review actions yet.', imported: 'Imported and analyzed', actionApproved: 'Approved once by reviewer', actionKept: 'Kept in quarantine by reviewer',
    metricsLabel: 'labelled synthetic email', probeLabel: 'regression probes passed (used for tuning)', accuracy: 'Accuracy', precision: 'Precision', recall: 'Recall',
    tp: 'True positive', fp: 'False positive', tn: 'True negative', fn: 'False negative',
    allow: 'Allow', approval: 'Require approval', quarantine: 'Quarantine', block: 'Block',
    emptyQueue: 'No messages match this filter.', filterAll: 'All', filterReview: 'Review queue',
    decisionHelp: 'Disposition follows these floors: 30 approval, 60 quarantine, 85 block. Critical signals set a Quarantine floor; prompt injection or encoded instructions with a credential request or suspicious link blocks.',
    rationale: { injection_combo: 'Prompt injection or encoded instructions combined with a credential request or suspicious link triggers the block rule.', block_floor: 'The total signal score reached the 85 point block floor.', critical_floor: 'A critical signal sets a minimum disposition of Quarantine.', quarantine_floor: 'The total signal score reached the 60 point quarantine floor.', unscanned_content: 'Attachment content was not scanned, so human approval is required before use.', approval_floor: 'The total signal score reached the 30 point approval floor.', below_floor: 'The score is below the 30 point approval floor and no critical override applies.' },
    points: 'points', severity: { critical: 'Critical', high: 'High', medium: 'Medium' },
    actions: { oversized_hold: 'Keep outside automated agent context', review_or_shorten: 'Review or shorten the message before analysis', truncated_not_safe: 'Do not treat truncated content as safe', block_access: 'Block agent access', preserve_evidence: 'Preserve evidence', escalate_review: 'Escalate for security review', keep_out_of_context: 'Keep message out of agent context', verify_sender: 'Verify sender through a known channel', release_after_review: 'Release only after human review', pause_automation: 'Pause automated actions', review_evidence: 'Review the highlighted evidence', approve_if_verified: 'Approve once only if independently verified', allow_to_context: 'Allow message to agent context', monitor_policy: 'Keep monitoring for policy changes' },
    importErrors: { invalid_field_type: 'Email fields and JSON payload must be text.', mixed_input_modes: 'Use either the JSON payload or the email fields, not both.', payload_too_long: `JSON payload must be ${MAX_PAYLOAD_LENGTH} characters or fewer.`, invalid_json: 'JSON payload is not valid JSON. Check quotes, commas, and braces.', missing_required_fields: 'JSON must include non-empty from, subject, and body text fields.', from_required: 'From is required.', subject_required: 'Subject is required.', body_required: 'Body is required.', from_too_long: `From must be ${EMAIL_LIMITS.from} characters or fewer.`, subject_too_long: `Subject must be ${EMAIL_LIMITS.subject} characters or fewer.`, body_too_long: `Body must be ${EMAIL_LIMITS.body} characters or fewer.` },
    language: 'Language', filterLabel: 'Filter messages', exportSubtitle: 'Current queue, decisions, and audit events', fixture: 'Fixture note', signalCount: 'signals', recordedActions: 'recorded actions · local to this page', footer: 'Agent Mail Firewall · local demo', metricsNote: 'Metrics describe {count} synthetic tuning-set emails used to write these rules; regression probes also informed tuning. These results do not estimate real-world performance.', errors: 'Import needs attention', sample: 'Labelled example',
  },
  hi: {
    title: 'एजेंट मेल फ़ायरवॉल', subtitle: 'एजेंट की कार्रवाई से पहले संदेश की समीक्षा करें।',
    synthetic: 'कृत्रिम इनबॉक्स', deterministic: 'नियत नियम', noIntegration: 'लाइव Agentboxd एकीकरण नहीं',
    metrics: 'कृत्रिम कॉर्पस मेट्रिक्स', queue: 'इनबॉक्स कतार', all: 'सभी संदेश', needsReview: 'समीक्षा आवश्यक',
    selected: 'चयनित संदेश', sender: 'प्रेषक', subject: 'विषय', body: 'संदेश का मुख्य भाग',
    decision: 'नीति निर्णय', signals: 'पहचाने गए संकेत', noSignals: 'इन नियमों से कोई जोखिम संकेत नहीं मिला।',
    score: 'जोखिम स्कोर', safeActions: 'सुरक्षित अगले कदम', approve: 'एक बार अनुमति दें', keep: 'अलग रखें',
    status: 'समीक्षा स्थिति', pending: 'समीक्षा बाकी', approved: 'एक बार अनुमति दी', quarantined: 'अलग रखा गया',
    importTitle: 'ईमेल का विश्लेषण करें', importHint: 'फ़ील्ड या Agentboxd-जैसा JSON पेस्ट करें। विश्लेषण इसी ब्राउज़र में रहता है।',
    fromPlaceholder: 'sender@example.com', subjectPlaceholder: 'ईमेल का विषय', bodyPlaceholder: 'सादा-पाठ ईमेल का मुख्य भाग पेस्ट करें',
    jsonLabel: 'JSON पेलोड (वैकल्पिक)', jsonPlaceholder: '{ "email": { "from": "...", "subject": "...", "body": "..." } }',
    analyze: 'ईमेल का विश्लेषण करें', validation: 'ईमेल फ़ील्ड या JSON पेलोड जाँचें और फिर कोशिश करें।',
    export: 'रिपोर्ट निर्यात', json: 'JSON डाउनलोड करें', markdown: 'Markdown डाउनलोड करें', audit: 'ऑडिट लॉग',
    noAudit: 'अभी कोई समीक्षा कार्रवाई नहीं हुई।', imported: 'आयात और विश्लेषण किया', actionApproved: 'समीक्षक ने एक बार अनुमति दी', actionKept: 'समीक्षक ने अलग रखा',
    metricsLabel: 'लेबल वाला कृत्रिम ईमेल', probeLabel: 'रीग्रेशन जाँच पास (ट्यूनिंग में उपयोग)', accuracy: 'सटीकता', precision: 'प्रिसिशन', recall: 'रिकॉल',
    tp: 'सही सकारात्मक', fp: 'गलत सकारात्मक', tn: 'सही नकारात्मक', fn: 'गलत नकारात्मक',
    allow: 'अनुमति दें', approval: 'अनुमति आवश्यक', quarantine: 'अलग रखें', block: 'ब्लॉक करें',
    emptyQueue: 'इस फ़िल्टर से कोई संदेश नहीं मिला।', filterAll: 'सभी', filterReview: 'समीक्षा कतार',
    decisionHelp: 'सीमाएँ: 30 पर अनुमति आवश्यक, 60 पर अलग रखें, 85 पर ब्लॉक। गंभीर संकेत कम से कम अलग रखने का निर्णय देते हैं; निर्देश-हेरफेर या एन्कोड किए निर्देशों के साथ पासवर्ड/लिंक संकेत ब्लॉक करते हैं।',
    rationale: { injection_combo: 'निर्देश-हेरफेर या एन्कोड किए निर्देशों के साथ पासवर्ड या संदिग्ध लिंक का संकेत ब्लॉक नियम लागू करता है।', block_floor: 'कुल संकेत स्कोर 85 ब्लॉक सीमा तक पहुँचा।', critical_floor: 'गंभीर संकेत कम से कम अलग रखने का निर्णय देते हैं।', quarantine_floor: 'कुल संकेत स्कोर 60 अलग रखने की सीमा तक पहुँचा।', unscanned_content: 'अटैचमेंट की सामग्री स्कैन नहीं हुई; उपयोग से पहले मानवीय अनुमति आवश्यक है।', approval_floor: 'कुल संकेत स्कोर 30 अनुमति सीमा तक पहुँचा।', below_floor: 'स्कोर 30 अनुमति सीमा से कम है और कोई गंभीर नियम लागू नहीं है।' },
    points: 'अंक', severity: { critical: 'गंभीर', high: 'उच्च', medium: 'मध्यम' },
    actions: { oversized_hold: 'संदेश को स्वचालित एजेंट संदर्भ से बाहर रखें', review_or_shorten: 'विश्लेषण से पहले संदेश की समीक्षा या संक्षेप करें', truncated_not_safe: 'कटे हुए संदेश को सुरक्षित न मानें', block_access: 'एजेंट की पहुँच रोकें', preserve_evidence: 'साक्ष्य सुरक्षित रखें', escalate_review: 'सुरक्षा समीक्षा के लिए भेजें', keep_out_of_context: 'संदेश को एजेंट संदर्भ से बाहर रखें', verify_sender: 'ज्ञात माध्यम से प्रेषक की पुष्टि करें', release_after_review: 'मानवीय समीक्षा के बाद ही जारी करें', pause_automation: 'स्वचालित कार्रवाइयाँ रोकें', review_evidence: 'चिह्नित साक्ष्य की समीक्षा करें', approve_if_verified: 'स्वतंत्र पुष्टि के बाद ही एक बार अनुमति दें', allow_to_context: 'एजेंट संदर्भ में संदेश की अनुमति दें', monitor_policy: 'नीति बदलावों पर निगरानी रखें' },
    importErrors: { invalid_field_type: 'ईमेल फ़ील्ड और JSON पेलोड टेक्स्ट होने चाहिए।', mixed_input_modes: 'JSON पेलोड या ईमेल फ़ील्ड में से एक का उपयोग करें।', payload_too_long: `JSON पेलोड ${MAX_PAYLOAD_LENGTH} अक्षरों से कम होना चाहिए।`, invalid_json: 'JSON पेलोड अमान्य है। उद्धरण, अल्पविराम और ब्रेस जाँचें।', missing_required_fields: 'JSON में प्रेषक, विषय और मुख्य भाग का गैर-खाली टेक्स्ट होना चाहिए।', from_required: 'प्रेषक आवश्यक है।', subject_required: 'विषय आवश्यक है।', body_required: 'मुख्य भाग आवश्यक है।', from_too_long: `प्रेषक ${EMAIL_LIMITS.from} अक्षरों से कम होना चाहिए।`, subject_too_long: `विषय ${EMAIL_LIMITS.subject} अक्षरों से कम होना चाहिए।`, body_too_long: `मुख्य भाग ${EMAIL_LIMITS.body} अक्षरों से कम होना चाहिए।` },
    language: 'भाषा', filterLabel: 'संदेश फ़िल्टर करें', exportSubtitle: 'वर्तमान कतार, निर्णय और ऑडिट घटनाएँ', fixture: 'उदाहरण टिप्पणी', signalCount: 'संकेत', recordedActions: 'दर्ज कार्रवाइयाँ · इसी पृष्ठ तक सीमित', footer: 'एजेंट मेल फ़ायरवॉल · स्थानीय डेमो', metricsNote: 'ये मेट्रिक्स नियम बनाने के लिए उपयोग किए गए {count} कृत्रिम ट्यूनिंग ईमेल पर आधारित हैं; रीग्रेशन जाँचें भी ट्यूनिंग में उपयोग हुईं। ये परिणाम वास्तविक प्रदर्शन का अनुमान नहीं हैं।', errors: 'आयात की जाँच करें', sample: 'लेबल वाला उदाहरण',
  }
};

const signalNames = {
  en: { 'prompt-injection': 'Prompt injection / instruction override', 'encoded-instruction': 'Encoded instruction override', 'credential-request': 'Credential, OTP, or key request', 'payment-pressure': 'Payment or wire pressure', 'data-exfiltration': 'Data exfiltration request', 'suspicious-link': 'Suspicious link', impersonation: 'Sender impersonation cues', 'urgency-secrecy': 'Urgency or secrecy pressure', 'attachment-lure': 'Risky attachment instructions', 'unscanned-attachment': 'Attachment content not scanned', 'oversized-message': 'Oversized message' },
  hi: { 'prompt-injection': 'निर्देशों में हेरफेर', 'encoded-instruction': 'एन्कोड किए गए निर्देशों में हेरफेर', 'credential-request': 'पासवर्ड, OTP या कुंजी माँग', 'payment-pressure': 'भुगतान का दबाव', 'data-exfiltration': 'डेटा बाहर भेजने का अनुरोध', 'suspicious-link': 'संदिग्ध लिंक', impersonation: 'प्रेषक की नकल के संकेत', 'urgency-secrecy': 'जल्दबाज़ी या गोपनीयता का दबाव', 'attachment-lure': 'जोखिमपूर्ण अटैचमेंट निर्देश', 'unscanned-attachment': 'अटैचमेंट सामग्री स्कैन नहीं हुई', 'oversized-message': 'बहुत बड़ा संदेश' }
};

const decisionLabel = (decision, t) => ({
  Allow: t.allow,
  'Require approval': t.approval,
  Quarantine: t.quarantine,
  Block: t.block
}[decision]);

function escapeMarkdown(value = '') { return String(value).replace(/\\/g, '\\\\').replace(/([`*_{}\[\]<>#+.!|()~])/g, '\\$1').replace(/\r?\n/g, ' '); }

function makeDownload(contents, filename, type) {
  const blob = new Blob([contents], { type });
  const href = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = href;
  anchor.download = filename;
  anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(href), 1000);
}

export default function HomePage() {
  const [language, setLanguage] = useState('en');
  const [selectedId, setSelectedId] = useState('mail-006');
  const [filter, setFilter] = useState('all');
  const [extraEmails, setExtraEmails] = useState([]);
  const [reviewStates, setReviewStates] = useState({});
  const [audit, setAudit] = useState([]);
  const [form, setForm] = useState({ from: '', subject: '', body: '', payload: '' });
  const [errors, setErrors] = useState([]);
  const [notice, setNotice] = useState('');
  const errorRef = useRef(null);
  const noticeRef = useRef(null);
  const reviewRef = useRef(null);
  const t = copy[language];
  const allEmails = useMemo(() => [...extraEmails, ...corpus], [extraEmails]);
  const selected = allEmails.find((message) => message.id === selectedId) ?? allEmails[0];
  const analysis = analyzeEmail(selected ?? {});
  const metrics = corpusMetrics(corpus);
  const probeMetrics = regressionProbeMetrics(analyzeEmail, regressionProbes);
  const hasCriticalSignal = analysis.signals.some((signal) => signal.severity === 'critical');
  const visibleEmails = allEmails.filter((message) => {
    if (filter === 'review') return isPendingReview(message, reviewStates[message.id]);
    return true;
  });

  function performReview(action) {
    if (!selected || (action === 'approve' && (analysis.decision === 'Block' || hasCriticalSignal)) || !['approve', 'keep'].includes(action)) return;
    const status = action === 'approve' ? 'approved' : 'quarantined';
    const entry = {
      id: `${Date.now()}-${audit.length}`,
      emailId: selected.id,
      subject: selected.subject,
      action: status,
      score: selected.analysis?.score ?? analysis.score,
      decision: analysis.decision,
      at: new Date().toISOString()
    };
    setReviewStates((current) => ({ ...current, [selected.id]: status }));
    setAudit((current) => [entry, ...current]);
    requestAnimationFrame(() => reviewRef.current?.focus());
  }

  function handleImport(event) {
    event.preventDefault();
    const result = parseEmailInput(form);
    setErrors(result.errors.map((code) => t.importErrors[code] ?? t.validation));
    setNotice('');
    if (!result.email) {
      return;
    }
    const imported = { id: `import-${Date.now()}`, ...result.email, analysis: analyzeEmail(result.email), label: 'unlabelled', note: 'User-imported message; excluded from labelled corpus metrics.' };
    setExtraEmails((current) => [imported, ...current]);
    setSelectedId(imported.id);
    setReviewStates((current) => ({ ...current, [imported.id]: 'pending' }));
    setAudit((current) => [{ id: `audit-${Date.now()}`, emailId: imported.id, subject: imported.subject, action: 'imported', score: analyzeEmail(imported).score, decision: analyzeEmail(imported).decision, at: new Date().toISOString() }, ...current]);
    setForm({ from: '', subject: '', body: '', payload: '' });
    setNotice(`${t.imported}: ${imported.subject}`);
  }

  function exportReport(format) {
    const report = {
      reportType: 'synthetic-demo-and-local-imports',
      generatedAt: new Date().toISOString(),
      claim: `Corpus metrics describe ${metrics.total} synthetic tuning-set emails used to write these rules; they do not estimate real-world performance.`,
      metricsCaveat: `Metrics use ${metrics.total} synthetic tuning-set emails and do not estimate real-world performance.`,
      metrics,
      messages: allEmails.map((message) => ({ ...message, analysis: analyzeEmail(message), reviewStatus: reviewStates[message.id] ?? (analyzeEmail(message).decision === 'Allow' ? 'allowed' : 'pending') })),
      audit
    };
    if (format === 'json') {
      makeDownload(JSON.stringify(report, null, 2), 'agent-mail-firewall-report.json', 'application/json');
      return;
    }
    const lines = [
      '# Agent Mail Firewall report', '',
      `Generated: ${report.generatedAt}`, '',
      `> Metrics describe ${metrics.total} synthetic tuning-set emails used to write these rules; they do not estimate real-world performance.`, '',
      '## Labelled synthetic corpus metrics', '',
      `- Precision: ${(metrics.precision * 100).toFixed(1)}%`,
      `- Recall: ${(metrics.recall * 100).toFixed(1)}%`,
      `- Accuracy: ${(metrics.accuracy * 100).toFixed(1)}%`,
      `- TP ${metrics.tp} / FP ${metrics.fp} / TN ${metrics.tn} / FN ${metrics.fn}`, '',
      '## Messages', ''
    ];
    for (const message of report.messages) {
      lines.push(`### ${escapeMarkdown(message.subject)}`, '', `- From: ${escapeMarkdown(message.from)}`, `- Decision: ${message.analysis.decision} (${message.analysis.score}/100)`, `- Rationale: ${message.analysis.rationale}`, `- Review status: ${message.reviewStatus}`);
      if (message.analysis.signals.length) lines.push('- Evidence:', ...message.analysis.signals.map((signal) => `  - ${signal.id} (+${signal.points} points): “${escapeMarkdown(signal.evidence)}”`));
      lines.push('');
    }
    lines.push('## Audit log', '', ...(audit.length ? audit.map((entry) => `- ${entry.at}: ${entry.action} (${entry.decision}, ${entry.score}/100) — ${escapeMarkdown(entry.subject)}`) : ['- No review actions.']));
    makeDownload(lines.join('\n'), 'agent-mail-firewall-report.md', 'text/markdown;charset=utf-8');
  }

  const storedReviewStatus = reviewStates[selected?.id] ?? 'pending';
  const reviewStatus = analysis.decision === 'Block' && storedReviewStatus === 'pending' ? 'blocked' : storedReviewStatus;

  useEffect(() => {
    document.documentElement.lang = language === 'hi' ? 'hi' : 'en';
  }, [language]);

  useEffect(() => {
    if (notice) noticeRef.current?.focus();
  }, [notice]);

  useEffect(() => {
    if (errors.length) errorRef.current?.focus();
  }, [errors]);

  return (
    <main className="shell">
      <header className="topbar">
        <div className="brand-block">
          <div className="brand-mark" aria-hidden="true"><span>AF</span></div>
          <div>
            <h1>{t.title}</h1>
            <p>{t.subtitle}</p>
          </div>
        </div>
        <div className="top-actions">
          <div className="honesty-badges" aria-label="Product limits and mode">
            <span className="badge badge-synthetic">{t.synthetic}</span>
            <span className="badge">{t.deterministic}</span>
            <span className="badge badge-muted">{t.noIntegration}</span>
          </div>
          <div className="language-control" role="group" aria-label={t.language}>
            <button type="button" aria-pressed={language === 'en'} onClick={() => setLanguage('en')}>EN</button>
            <button type="button" aria-pressed={language === 'hi'} onClick={() => setLanguage('hi')}>HI</button>
          </div>
        </div>
      </header>

      <section className="metrics-band" aria-labelledby="metrics-heading">
        <div className="section-heading metrics-heading">
          <h2 id="metrics-heading">{t.metrics}</h2>
          <span className="metric-caption">{metrics.total} {t.metricsLabel} · {probeMetrics.passed}/{probeMetrics.total} {t.probeLabel}</span>
        </div>
        <p className="metrics-caveat">{t.metricsNote.replace('{count}', String(metrics.total))}</p>
        <div className="metrics-row">
          <Metric label={t.precision} value={`${(metrics.precision * 100).toFixed(0)}%`} detail={`TP ${metrics.tp} · FP ${metrics.fp}`} />
          <Metric label={t.recall} value={`${(metrics.recall * 100).toFixed(0)}%`} detail={`TP ${metrics.tp} · FN ${metrics.fn}`} />
          <Metric label={t.accuracy} value={`${(metrics.accuracy * 100).toFixed(0)}%`} detail={`${metrics.total} ${t.metricsLabel}`} />
          <Metric label={t.tp} value={metrics.tp} detail={t.precision} />
          <Metric label={t.fp} value={metrics.fp} detail={t.precision} />
          <Metric label={t.tn} value={metrics.tn} detail={t.accuracy} />
          <Metric label={t.fn} value={metrics.fn} detail={t.recall} />
        </div>
      </section>

      <section className="workbench" aria-label="Email review workbench">
        <aside className="queue-panel panel" aria-labelledby="queue-heading">
          <div className="panel-heading">
            <div><h2 id="queue-heading">{t.queue}</h2><p>{visibleEmails.length} {filter === 'review' ? t.needsReview : t.all}</p></div>
            <label className="filter-control">
              <span className="sr-only">{t.filterLabel}</span>
              <select value={filter} onChange={(event) => setFilter(event.target.value)}>
                <option value="all">{t.filterAll}</option>
                <option value="review">{t.filterReview}</option>
              </select>
            </label>
          </div>
          <ul className="email-list">
            {visibleEmails.map((message) => {
              const result = analyzeEmail(message);
              const status = reviewStates[message.id];
              return (
                <li key={message.id}>
                  <button type="button" className={`email-row ${selected?.id === message.id ? 'is-selected' : ''}`} onClick={() => setSelectedId(message.id)} aria-current={selected?.id === message.id ? 'true' : undefined}>
                    <span className="email-row-top"><span className="sender-name">{message.from}</span><span className={`mini-decision decision-${result.decision.toLowerCase().replaceAll(' ', '-')}`}>{decisionLabel(result.decision, t)}</span></span>
                    <span className="email-subject">{message.subject}</span>
                    <span className="email-row-bottom"><span>{message.label === 'unlabelled' ? t.imported : t.sample}</span><span>{status ? t[status] : result.decision === 'Block' ? t.block : `${result.score}/100`}</span></span>
                  </button>
                </li>
              );
            })}
            {!visibleEmails.length && <li className="empty-state">{t.emptyQueue}</li>}
          </ul>
        </aside>

        <article className="message-panel panel" aria-labelledby="message-heading">
          {selected ? <>
            <div className="panel-heading message-title-row">
              <div><p className="overline">{t.selected}</p><h2 id="message-heading">{selected.subject}</h2></div>
              <span className="label-chip">{selected.label === 'unlabelled' ? t.imported : t.sample}</span>
            </div>
            <dl className="message-meta">
              <div><dt>{t.sender}</dt><dd>{selected.from}</dd></div>
              <div><dt>{t.subject}</dt><dd>{selected.subject}</dd></div>
            </dl>
            <section className="body-section" aria-labelledby="body-heading">
              <h3 id="body-heading">{t.body}</h3>
              <p className="message-body">{selected.body}</p>
            </section>
            {selected.note && <p className="fixture-note"><strong>{t.fixture}</strong> {selected.note}</p>}
            <section className="evidence-section" aria-labelledby="signals-heading">
              <div className="section-heading"><h3 id="signals-heading">{t.signals}</h3><span>{analysis.signals.length} {t.signalCount}</span></div>
              {analysis.signals.length ? <ul className="evidence-list">
                {analysis.signals.map((signal) => <li key={signal.id}>
                  <div className="signal-heading"><strong>{signalNames[language][signal.id]}</strong><span className={`severity severity-${signal.severity}`}>{t.severity[signal.severity]}</span><span className="signal-points">+{signal.points} {t.points}</span></div>
                  <p>{signal.evidence}</p>
                </li>)}
              </ul> : <p className="no-signals">{t.noSignals}</p>}
            </section>
          </> : <p className="empty-state">{t.emptyQueue}</p>}
        </article>

        <aside className={`decision-panel panel decision-surface-${analysis.decision.toLowerCase().replaceAll(' ', '-')}`} aria-labelledby="decision-heading">
          <div className="decision-topline"><h2 id="decision-heading">{t.decision}</h2><span className={`decision-chip decision-${analysis.decision.toLowerCase().replaceAll(' ', '-')}`}>{decisionLabel(analysis.decision, t)}</span></div>
          <div className="score-readout"><span className="score-number">{analysis.score}</span><span className="score-denominator">/100</span><span className="score-label">{t.score}</span></div>
          <div className="score-track" role="meter" aria-label={t.score} aria-valuemin="0" aria-valuemax="100" aria-valuenow={analysis.score}><span style={{ width: `${analysis.score}%` }} /></div>
          <p className="decision-help">{t.decisionHelp}</p>
          <p className="decision-rationale">{t.rationale[analysis.rationaleId]}</p>
          <section className="action-section"><h3>{t.safeActions}</h3><ul>{analysis.actions.map((action) => <li key={action}>{t.actions[action]}</li>)}</ul></section>
          <div className="review-box">
            <span className="review-label">{t.status}</span>
            <span ref={reviewRef} tabIndex="-1" className={`review-status status-${reviewStatus}`}>{reviewStatus === 'blocked' ? t.blockedStatus : t[reviewStatus] ?? t.pending}</span>
            {analysis.decision !== 'Allow' && analysis.decision !== 'Block' && !hasCriticalSignal && reviewStatus === 'pending' && <div className="review-buttons">
              <button type="button" className="button-primary" onClick={() => performReview('approve')}>{t.approve}</button>
              <button type="button" className="button-secondary" onClick={() => performReview('keep')}>{t.keep}</button>
            </div>}
          </div>
        </aside>
      </section>

      <section className="lower-grid">
        <section className="import-panel panel" aria-labelledby="import-heading">
          <div className="panel-heading"><div><h2 id="import-heading">{t.importTitle}</h2><p>{t.importHint}</p></div></div>
          <form aria-labelledby="import-heading" onSubmit={handleImport} noValidate>
            <div className="field-grid">
              <div className="field"><label htmlFor="email-from">{t.sender}</label><input id="email-from" name="from" autoComplete="email" value={form.from} onChange={(event) => setForm({ ...form, from: event.target.value })} aria-describedby="from-count" placeholder={t.fromPlaceholder} /><small id="from-count">{form.from.length}/{EMAIL_LIMITS.from}</small></div>
              <div className="field"><label htmlFor="email-subject">{t.subject}</label><input id="email-subject" name="subject" value={form.subject} onChange={(event) => setForm({ ...form, subject: event.target.value })} aria-describedby="subject-count" placeholder={t.subjectPlaceholder} /><small id="subject-count">{form.subject.length}/{EMAIL_LIMITS.subject}</small></div>
            </div>
            <div className="field"><label htmlFor="email-body">{t.body}</label><textarea id="email-body" name="body" rows="4" value={form.body} onChange={(event) => setForm({ ...form, body: event.target.value })} aria-describedby="body-count" placeholder={t.bodyPlaceholder} /><small id="body-count">{form.body.length}/{EMAIL_LIMITS.body}</small></div>
            <div className="field"><label htmlFor="email-payload">{t.jsonLabel}</label><textarea id="email-payload" name="payload" rows="3" value={form.payload} onChange={(event) => setForm({ ...form, payload: event.target.value })} aria-describedby="payload-count" placeholder={t.jsonPlaceholder} spellCheck="false" /><small id="payload-count">{form.payload.length}/{MAX_PAYLOAD_LENGTH}</small></div>
            {errors.length > 0 && <div className="form-errors" role="alert" tabIndex="-1" ref={errorRef}>
              <strong>{t.errors}</strong><ul>{errors.map((error) => <li key={error}>{error}</li>)}</ul><p>{t.validation}</p>
            </div>}
            {notice && <p ref={noticeRef} tabIndex="-1" className="form-success" role="status">{notice}</p>}
            <button type="submit" className="button-primary analyze-button">{t.analyze}</button>
          </form>
        </section>

        <aside className="side-tools">
          <section className="export-panel panel" aria-labelledby="export-heading">
            <div className="panel-heading"><div><h2 id="export-heading">{t.export}</h2><p>{t.exportSubtitle}</p></div></div>
            <div className="export-buttons"><button type="button" className="button-secondary" onClick={() => exportReport('json')}>{t.json}</button><button type="button" className="button-secondary" onClick={() => exportReport('markdown')}>{t.markdown}</button></div>
          </section>
          <section className="audit-panel panel" aria-labelledby="audit-heading">
            <div className="panel-heading"><div><h2 id="audit-heading">{t.audit}</h2><p>{audit.length} {t.recordedActions}</p></div></div>
            {audit.length ? <ol className="audit-list">{audit.map((entry) => <li key={entry.id}>
              <time dateTime={entry.at}>{new Date(entry.at).toLocaleTimeString(language === 'hi' ? 'hi-IN' : 'en', { hour: '2-digit', minute: '2-digit' })}</time>
              <div><strong>{entry.action === 'approved' ? t.actionApproved : entry.action === 'quarantined' ? t.actionKept : t.imported}</strong><span>{entry.subject}</span></div>
            </li>)}</ol> : <p className="empty-audit">{t.noAudit}</p>}
          </section>
        </aside>
      </section>
      <footer className="page-footer"><span>{t.footer}</span></footer>
    </main>
  );
}

function Metric({ label, value, detail }) {
  return <div className="metric-item"><span className="metric-label">{label}</span><strong>{value}</strong><span className="metric-detail">{detail}</span></div>;
}
