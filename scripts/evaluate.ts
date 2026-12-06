import fs from 'node:fs';
import path from 'node:path';
import { runScamAnalysis } from '../app/analyzerService.ts';
import { InputMode, RiskLevel } from '../app/types.ts';

interface DatasetSample {
  id: string;
  label: 'scam' | 'legitimate';
  category: string;
  mode: 'text' | 'url' | 'email';
  input: string;
}

export interface EvaluationMetrics {
  total: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
  falsePositiveRate: number;
  accuracy: number;
  misclassified: Array<{ id: string; expected: string; predictedLevel: RiskLevel; score: number }>;
}

export async function runDatasetEvaluation(): Promise<EvaluationMetrics> {
  const datasetPath = path.resolve(process.cwd(), 'tests/fixtures/labeled_dataset.json');
  const samples = JSON.parse(fs.readFileSync(datasetPath, 'utf-8')) as DatasetSample[];

  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  const misclassified: EvaluationMetrics['misclassified'] = [];

  for (const sample of samples) {
    const mode =
      sample.mode === 'url'
        ? InputMode.URL
        : sample.mode === 'email'
          ? InputMode.EMAIL
          : InputMode.TEXT;

    const result = await runScamAnalysis({
      mode,
      text: mode === InputMode.TEXT ? sample.input : undefined,
      url: mode === InputMode.URL ? sample.input : undefined,
      rawEmail: mode === InputMode.EMAIL ? sample.input : undefined,
      useAiExplanation: false,
    });

    // Medium/High/Critical (>= 25) counts as flagged positive; Low (< 25) counts as safe/negative
    const predictedScam = result.riskLevel !== RiskLevel.LOW;

    if (sample.label === 'scam' && predictedScam) tp += 1;
    else if (sample.label === 'legitimate' && !predictedScam) tn += 1;
    else if (sample.label === 'legitimate' && predictedScam) {
      fp += 1;
      misclassified.push({
        id: sample.id,
        expected: sample.label,
        predictedLevel: result.riskLevel,
        score: result.riskScore,
      });
    } else if (sample.label === 'scam' && !predictedScam) {
      fn += 1;
      misclassified.push({
        id: sample.id,
        expected: sample.label,
        predictedLevel: result.riskLevel,
        score: result.riskScore,
      });
    }
  }

  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const falsePositiveRate = fp + tn > 0 ? fp / (fp + tn) : 0;
  const accuracy = samples.length > 0 ? (tp + tn) / samples.length : 0;

  return {
    total: samples.length,
    tp,
    fp,
    tn,
    fn,
    precision: Number(precision.toFixed(4)),
    recall: Number(recall.toFixed(4)),
    f1: Number(f1.toFixed(4)),
    falsePositiveRate: Number(falsePositiveRate.toFixed(4)),
    accuracy: Number(accuracy.toFixed(4)),
    misclassified,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runDatasetEvaluation().then((metrics) => {
    console.log('\n=== AI Scam Shield Evaluation Report ===');
    console.log(JSON.stringify(metrics, null, 2));
    if (metrics.f1 < 0.9 || metrics.falsePositiveRate > 0.1) {
      process.exitCode = 1;
    }
  });
}
