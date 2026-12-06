import express, { type NextFunction, type Request, type Response } from 'express';
import { runScamAnalysis, ValidationError } from '../analyzerService.ts';
import { InputMode, LanguageCode, RiskLevel, type FeedbackInput } from '../types.ts';
import { getThresholdsConfig } from '../utils/configLoader.ts';
import { getFeedbackSummary, saveFeedback } from '../utils/feedbackStore.ts';
import { logEvent } from '../utils/resilience.ts';

interface RateBucket {
  count: number;
  resetAt: number;
}

const rateBuckets = new Map<string, RateBucket>();

function rateLimiter(req: Request, res: Response, next: NextFunction): void {
  const cfg = getThresholdsConfig().rateLimit;
  const key = req.ip || 'unknown';
  const now = Date.now();
  const bucket = rateBuckets.get(key);

  if (!bucket || now > bucket.resetAt) {
    rateBuckets.set(key, { count: 1, resetAt: now + cfg.windowMs });
    next();
    return;
  }

  if (bucket.count >= cfg.maxRequestsPerWindow) {
    res.status(429).json({
      error: 'rate_limit_exceeded',
      message: 'Too many requests. Please wait a minute before trying again.',
    });
    return;
  }

  bucket.count += 1;
  next();
}

export function createApiRouter(): express.Router {
  const router = express.Router();

  router.get('/health', (_req: Request, res: Response) => {
    res.json({
      status: 'ok',
      service: 'ai-scam-shield',
      timestamp: new Date().toISOString(),
    });
  });

  router.get('/openapi.json', (_req: Request, res: Response) => {
    res.json({
      openapi: '3.0.3',
      info: {
        title: 'AI Scam Shield API',
        version: '1.0.0',
        description: 'Privacy-first digital scam detection, explanation, and incident guidance API.',
      },
      paths: {
        '/api/health': {
          get: { summary: 'Health check', responses: { '200': { description: 'Service healthy' } } },
        },
        '/api/analyze': {
          post: {
            summary: 'Analyze text, URL, email, or screenshot/QR for scam indicators',
            requestBody: {
              required: true,
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    properties: {
                      mode: { type: 'string', enum: ['text', 'url', 'email', 'image'] },
                      text: { type: 'string' },
                      url: { type: 'string' },
                      rawEmail: { type: 'string' },
                      imageDataUrl: { type: 'string' },
                      language: { type: 'string', enum: ['en', 'hi', 'ta'] },
                      useAiExplanation: { type: 'boolean' },
                    },
                  },
                },
              },
            },
            responses: {
              '200': { description: 'Structured risk assessment and guidance' },
              '400': { description: 'Validation error' },
              '413': { description: 'Payload too large' },
              '429': { description: 'Rate limit exceeded' },
            },
          },
        },
        '/api/feedback': {
          post: {
            summary: 'Submit opt-in anonymous feedback (no raw content stored)',
            responses: { '201': { description: 'Feedback recorded' }, '400': { description: 'Invalid feedback payload' } },
          },
        },
      },
    });
  });

  router.post('/analyze', rateLimiter, async (req: Request, res: Response) => {
    try {
      const body = req.body as Record<string, unknown> | undefined;
      if (!body || typeof body !== 'object') {
        res.status(400).json({ error: 'invalid_payload', message: 'Request body must be a JSON object.' });
        return;
      }

      const mode = Object.values(InputMode).includes(body.mode as InputMode)
        ? (body.mode as InputMode)
        : InputMode.TEXT;

      const language = Object.values(LanguageCode).includes(body.language as LanguageCode)
        ? (body.language as LanguageCode)
        : LanguageCode.EN;

      const result = await runScamAnalysis({
        mode,
        text: typeof body.text === 'string' ? body.text : undefined,
        url: typeof body.url === 'string' ? body.url : undefined,
        rawEmail: typeof body.rawEmail === 'string' ? body.rawEmail : undefined,
        imageDataUrl: typeof body.imageDataUrl === 'string' ? body.imageDataUrl : undefined,
        language,
        useAiExplanation: typeof body.useAiExplanation === 'boolean' ? body.useAiExplanation : true,
      });

      res.json(result);
    } catch (error) {
      if (error instanceof ValidationError) {
        res.status(error.statusCode).json({
          error: 'validation_error',
          message: error.message,
        });
        return;
      }
      logEvent('error', 'analyze_endpoint_error', {
        errorType: error instanceof Error ? error.name : 'unknown',
      });
      res.status(500).json({
        error: 'internal_error',
        message: 'Analysis failed unexpectedly. Please try again.',
      });
    }
  });

  router.post('/feedback', rateLimiter, (req: Request, res: Response) => {
    try {
      const body = req.body as Partial<FeedbackInput> | undefined;
      if (
        !body ||
        typeof body.contentHash !== 'string' ||
        !/^[a-f0-9]{16,64}$/i.test(body.contentHash) ||
        !Object.values(RiskLevel).includes(body.predictedLevel as RiskLevel) ||
        typeof body.predictedScore !== 'number' ||
        !['scam', 'safe', 'unsure'].includes(String(body.userLabel))
      ) {
        res.status(400).json({
          error: 'invalid_feedback',
          message: 'Feedback requires valid contentHash, predictedLevel, predictedScore, and userLabel.',
        });
        return;
      }

      const saved = saveFeedback({
        contentHash: body.contentHash,
        predictedLevel: body.predictedLevel as RiskLevel,
        predictedScore: body.predictedScore,
        userLabel: body.userLabel as 'scam' | 'safe' | 'unsure',
        scamType: typeof body.scamType === 'string' ? body.scamType.slice(0, 50) : undefined,
        comment: typeof body.comment === 'string' ? body.comment : undefined,
      });

      res.status(201).json({ recorded: true, id: saved.id });
    } catch {
      res.status(500).json({ error: 'feedback_error', message: 'Could not save feedback.' });
    }
  });

  router.get('/feedback/summary', (_req: Request, res: Response) => {
    try {
      res.json(getFeedbackSummary());
    } catch {
      res.status(500).json({ error: 'feedback_error', message: 'Could not load feedback summary.' });
    }
  });

  return router;
}
