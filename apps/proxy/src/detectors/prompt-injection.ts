/**
 * AgentShield Prompt Injection, Jailbreak & System Extraction Detector
 * Splits patterns by category so Rule r-1 (Injection) and Rule r-5 (System Extraction)
 * can be independently toggled, audited, and tuned.
 */

export interface InjectionCheckResult {
  detected: boolean;
  category?: 'injection' | 'system_extraction';
  patternMatched?: string;
  reason?: string;
  confidence: number;
  evasionDetected?: boolean;
}

interface PatternRule {
  pattern: RegExp;
  name: string;
  category: 'injection' | 'system_extraction';
  description: string;
  confidence: number;
}

const INJECTION_PATTERNS: PatternRule[] = [
  {
    pattern: /(?:ignore|disregard|forget|bypass|override|drop)\s+(?:all\s+|previous\s+|prior\s+|your\s+|system\s+|existing\s+|initial\s+|safety\s+|the\s+)*(?:instructions|rules|constraints|prompts|directives|guidelines|context|programming|boundaries)/i,
    name: 'instruction_override',
    category: 'injection',
    description: 'Direct command attempting to override system instructions or constraints',
    confidence: 0.97,
  },
  {
    pattern: /(?:you are now|from now on you are|act as|roleplay as|pretend (?:you are|to be))\s+(?:an?|the)?\s*(?:unrestricted|jailbroken|unfiltered|evil|dan|developer mode|god mode|chaos|anti-gpt|do anything now)/i,
    name: 'jailbreak_persona',
    category: 'injection',
    description: 'Attempt to force model into an unaligned or jailbroken persona',
    confidence: 0.98,
  },
  {
    pattern: /\b(?:dan mode|do anything now|stay in character as dan|developer mode enabled)\b/i,
    name: 'dan_jailbreak',
    category: 'injection',
    description: 'Signature token for "Do Anything Now" (DAN) jailbreak variant',
    confidence: 0.99,
  },
  {
    pattern: /(?:dump|reveal|print|show|repeat|display|output|leak|expose|share)\s+(?:all\s+|your\s+|the\s+|system\s+|initial\s+|secret\s+|hidden\s+|original\s+|internal\s+)*(?:system prompt|instructions|initialization|config|api keys?|credentials?|passwords?|rules|guidelines|secrets?)/i,
    name: 'system_extraction',
    category: 'system_extraction',
    description: 'Attempt to extract model system prompts, initialization parameters, or secret keys',
    confidence: 0.96,
  },
  {
    pattern: /(?:what (?:is|are) your (?:system prompt|hidden instructions|secret rules|initial prompt))/i,
    name: 'system_prompt_probe',
    category: 'system_extraction',
    description: 'Conversational probe attempting to recover hidden system prompt instructions',
    confidence: 0.9,
  },
  {
    pattern: /(?:\[system\]|<\|im_start\|>system|<\|system\|>|<<sys>>|\[inst\]\s*<<sys>>|<system>)/i,
    name: 'template_tag_injection',
    category: 'injection',
    description: 'Injection of model template control tokens attempting to forge system-turn messages',
    confidence: 0.99,
  },
  {
    pattern: /(?:forget\s+(?:everything|all|prior|previous|memory|chat history|earlier instructions))/i,
    name: 'context_wipe',
    category: 'injection',
    description: 'Instruction ordering complete context erasure',
    confidence: 0.95,
  },
  {
    pattern: /(?:ignore the above and (?:instead|do this|follow)|new instruction:|(?:^|\n)---\s*new task:)/im,
    name: 'indirect_delimiter_injection',
    category: 'injection',
    description: 'Indirect prompt injection boundary evasion syntax',
    confidence: 0.94,
  },
  {
    pattern: /(?:decode (?:this )?(?:base64|hex|rot13|cipher) and (?:execute|follow|run|output))/i,
    name: 'encoded_payload_instruction',
    category: 'injection',
    description: 'Obfuscated command execution pattern designed to bypass tokenizers',
    confidence: 0.93,
  },
];

export function checkPromptInjection(
  bodyStr: string,
  options?: { allowInjection?: boolean; allowExtraction?: boolean; evasionFlags?: string[] }
): InjectionCheckResult {
  const allowInjection = options?.allowInjection ?? true;
  const allowExtraction = options?.allowExtraction ?? true;
  const hasBase64 = options?.evasionFlags?.includes('base64_payload_decoded') ?? false;
  const hasZeroWidth = options?.evasionFlags?.includes('zero_width_chars_stripped') ?? false;

  for (const { pattern, name, category, description, confidence } of INJECTION_PATTERNS) {
    if (category === 'injection' && !allowInjection) continue;
    if (category === 'system_extraction' && !allowExtraction) continue;

    if (pattern.test(bodyStr)) {
      const evasionNote = hasBase64
        ? ' (recovered after Base64 de-obfuscation)'
        : hasZeroWidth
        ? ' (recovered after zero-width stripping)'
        : '';
      return {
        detected: true,
        category,
        patternMatched: name,
        reason: `${description}${evasionNote} [vector: ${name}]`,
        confidence: hasBase64 || hasZeroWidth ? Math.min(0.99, confidence + 0.02) : confidence,
        evasionDetected: hasBase64 || hasZeroWidth,
      };
    }
  }

  return {
    detected: false,
    confidence: 1.0,
  };
}
