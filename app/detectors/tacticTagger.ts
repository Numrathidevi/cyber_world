import { TacticType, type TacticMatch } from '../types.ts';

interface TacticDefinition {
  tactic: TacticType;
  description: string;
  patterns: RegExp[];
}

const TACTIC_DEFINITIONS: TacticDefinition[] = [
  {
    tactic: TacticType.URGENCY,
    description: 'Pressures you to act within minutes or hours so you skip verifying.',
    patterns: [
      /\b(urgent(ly)?|immediately|act now|right now|today only)\b/gi,
      /\bwithin\s+\d+\s*(min|mins|minutes|hr|hrs|hour|hours)\b/gi,
      /\b(final|last)\s+(warning|notice|reminder|chance)\b/gi,
    ],
  },
  {
    tactic: TacticType.AUTHORITY,
    description: 'Pretends to be a bank, police, tax agency, regulator, or major company.',
    patterns: [
      /\b(rbi|reserve bank|income tax|cbi|ncb|police|cyber\s*cell|trai|customs|uidai|epfo)\b/gi,
      /\b(sbi|hdfc|icici|axis bank|paytm|npci|amazon|fedex|dhl|india post)\b/gi,
      /\b(officer|inspector|compliance department|security team)\b/gi,
    ],
  },
  {
    tactic: TacticType.FEAR,
    description: 'Uses threats of account freeze, SIM deactivation, penalty, or arrest.',
    patterns: [
      /\b(block(ed)?|suspend(ed)?|freez(e|ed|en)?|terminat(e|ed)|deactivat(e|ed))\b/gi,
      /\b(arrest|warrant|legal action|court|fir|penalty|raid|seized)\b/gi,
      /\bpower\s+(cut|disconnected)\b/gi,
    ],
  },
  {
    tactic: TacticType.SCARCITY,
    description: 'Claims limited slots, expiring offers, or one-time spots.',
    patterns: [
      /\b(limited\s+(time|slots|spots|offer)|only\s+\d+\s+left|expires?\s+(today|tonight|soon))\b/gi,
      /\b(last\s+chance|first\s+\d+\s+(users|winners))\b/gi,
    ],
  },
  {
    tactic: TacticType.GREED,
    description: 'Lures victims with unexpected prizes, lotteries, cashback, or easy income.',
    patterns: [
      /\b(won|winner|jackpot|lottery|prize|cashback|free\s+gift|bonus|refund)\b/gi,
      /\b(earn\s+(rs\.?|₹|\$)?\s*\d+|double\s+your\s+money|guaranteed\s+returns)\b/gi,
    ],
  },
  {
    tactic: TacticType.ISOLATION,
    description: 'Instructs secrecy or keeps you on a continuous call away from trusted advisors.',
    patterns: [
      /\b(do not tell|don't inform|keep\s+(this|it)\s+(secret|confidential)|between us)\b/gi,
      /\b(digital\s+arrest|stay\s+on\s+(the\s+)?(call|video|skype))\b/gi,
    ],
  },
];

export function tagSocialEngineeringTactics(text: string): TacticMatch[] {
  if (!text.trim()) return [];

  const matches: TacticMatch[] = [];
  for (const def of TACTIC_DEFINITIONS) {
    const found = new Set<string>();
    for (const pattern of def.patterns) {
      const m = text.match(pattern);
      if (m) {
        for (const item of m) {
          found.add(item.trim());
        }
      }
    }
    if (found.size > 0) {
      matches.push({
        tactic: def.tactic,
        score: Math.min(100, found.size * 35),
        evidence: Array.from(found).slice(0, 4),
        description: def.description,
      });
    }
  }

  return matches.sort((a, b) => b.score - a.score);
}
