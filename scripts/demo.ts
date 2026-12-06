import { runScamAnalysis } from '../app/analyzerService.ts';
import { InputMode } from '../app/types.ts';

async function runDemo() {
  console.log('\n================ AI SCAM SHIELD DEMO ================\n');

  // (a) Fake bank SMS
  const fakeSms =
    'URGENT: Your SBI YONO account will be blocked today! Update your PAN & KYC within 2 hours at http://sbi-kyc-update.com or share OTP to avoid suspension.';
  const resA = await runScamAnalysis({
    mode: InputMode.TEXT,
    text: fakeSms,
    useAiExplanation: false,
  });
  console.log('--- (a) Fake Bank SMS ---');
  console.log(`Verdict: ${resA.explanation.verdict} (${resA.riskLevel}, Score ${resA.riskScore}/100, Confidence ${Math.round(resA.confidence * 100)}%)`);
  console.log(`Highlighted Red Flags (${resA.highlights.length}):`, resA.highlights.map((h) => `"${h.text}" [${h.category}]`).join(', '));
  console.log('Do Steps:', resA.guidance.doSteps);
  console.log('Learning Tip:', resA.explanation.learningTip);

  // (b) Legitimate OTP message (NOT falsely flagged)
  const legitOtp =
    '849201 is your OTP for txn of Rs. 1,450 at Amazon via HDFC Bank Card ending 4821. Valid for 10 mins. Do NOT share this OTP with anyone.';
  const resB = await runScamAnalysis({
    mode: InputMode.TEXT,
    text: legitOtp,
    useAiExplanation: false,
  });
  console.log('\n--- (b) Legitimate HDFC OTP Message ---');
  console.log(`Verdict: ${resB.explanation.verdict} (${resB.riskLevel}, Score ${resB.riskScore}/100, Confidence ${Math.round(resB.confidence * 100)}%)`);
  console.log('Why:', resB.explanation.whyRisky);

  // (c) "I already clicked or paid" incident recovery flow
  console.log('\n--- (c) "I Already Clicked / Paid" Incident Recovery Flow ---');
  resA.guidance.incidentChecklist.forEach((step, idx) => {
    console.log(`${idx + 1}. ${step}`);
  });
  console.log('Official Reporting Links:', resA.guidance.reportingLinks.map((l) => `${l.label}: ${l.url}`).join(' | '));
  console.log('\n=====================================================\n');
}

runDemo().catch((err) => {
  console.error(err);
  process.exit(1);
});
